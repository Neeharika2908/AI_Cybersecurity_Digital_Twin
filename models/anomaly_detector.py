"""
models/anomaly_detector.py
============================
Unsupervised anomaly detection using:
  - Isolation Forest (default)
  - Local Outlier Factor
  - Autoencoder (Keras)
"""

import logging
import pickle
import json
import numpy as np
from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.metrics import (
    classification_report, confusion_matrix,
    roc_auc_score, f1_score
)

logger = logging.getLogger(__name__)


class AnomalyDetector:
    """
    Wraps multiple unsupervised anomaly detection algorithms
    behind a unified train / predict / evaluate interface.
    """

    ALGORITHMS = ["isolation_forest", "lof", "autoencoder"]

    def __init__(self, config: dict):
        cfg = config.get("anomaly_detector", {})
        self.algorithm = cfg.get("algorithm", "isolation_forest")
        self.contamination = cfg.get("contamination", 0.05)
        self.n_estimators = cfg.get("n_estimators", 200)
        self.random_state = cfg.get("random_state", 42)
        self.ae_cfg = cfg.get("autoencoder", {})
        self.model = None
        self.threshold = None
        logger.info(f"AnomalyDetector initialised — algorithm: {self.algorithm}")

    # ─────────────────────────────────────────────
    # Training
    # ─────────────────────────────────────────────

    def train(self, X_train: np.ndarray):
        """Fit the anomaly detection model."""
        logger.info(f"Training {self.algorithm} on {X_train.shape[0]} samples...")

        if self.algorithm == "isolation_forest":
            self._train_isolation_forest(X_train)
        elif self.algorithm == "lof":
            self._train_lof(X_train)
        elif self.algorithm == "autoencoder":
            self._train_autoencoder(X_train)
        else:
            raise ValueError(f"Unknown algorithm: {self.algorithm}. "
                             f"Choose from {self.ALGORITHMS}")

        logger.info("Training complete.")

    def _train_isolation_forest(self, X_train):
        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1
        )
        self.model.fit(X_train)

    def _train_lof(self, X_train):
        self.model = LocalOutlierFactor(
            n_neighbors=20,
            contamination=self.contamination,
            novelty=True,
            n_jobs=-1
        )
        self.model.fit(X_train)

    def _train_autoencoder(self, X_train):
        try:
            from models.autoencoder import build_autoencoder
        except ImportError:
            logger.warning("Keras not available. Falling back to Isolation Forest.")
            self._train_isolation_forest(X_train)
            return

        encoding_dim = self.ae_cfg.get("encoding_dim", 16)
        epochs = self.ae_cfg.get("epochs", 50)
        batch_size = self.ae_cfg.get("batch_size", 64)
        percentile = self.ae_cfg.get("threshold_percentile", 95)

        self.model, self.encoder = build_autoencoder(X_train.shape[1], encoding_dim)
        self.model.fit(
            X_train, X_train,
            epochs=epochs,
            batch_size=batch_size,
            validation_split=0.1,
            verbose=0
        )

        # Set reconstruction error threshold
        reconstructions = self.model.predict(X_train)
        errors = np.mean(np.abs(X_train - reconstructions), axis=1)
        self.threshold = np.percentile(errors, percentile)
        logger.info(f"Autoencoder threshold (p{percentile}): {self.threshold:.4f}")

    # ─────────────────────────────────────────────
    # Prediction
    # ─────────────────────────────────────────────

    def predict(self, X: np.ndarray) -> np.ndarray:
        """
        Returns binary labels: 1 = normal, -1 = anomaly
        (matches sklearn convention for Isolation Forest / LOF)
        """
        if self.model is None:
            raise RuntimeError("Model not trained. Call train() first.")

        if self.algorithm == "autoencoder":
            return self._predict_autoencoder(X)

        return self.model.predict(X)

    def anomaly_scores(self, X: np.ndarray) -> np.ndarray:
        """Return raw anomaly scores (higher = more anomalous)."""
        if self.algorithm == "isolation_forest":
            return -self.model.score_samples(X)
        elif self.algorithm == "lof":
            return -self.model.score_samples(X)
        elif self.algorithm == "autoencoder":
            recon = self.model.predict(X)
            return np.mean(np.abs(X - recon), axis=1)
        return np.zeros(X.shape[0])

    def _predict_autoencoder(self, X: np.ndarray) -> np.ndarray:
        errors = self.anomaly_scores(X)
        preds = np.where(errors > self.threshold, -1, 1)
        return preds

    # ─────────────────────────────────────────────
    # Evaluation
    # ─────────────────────────────────────────────

    def evaluate(self, X_test: np.ndarray, y_test: np.ndarray):
        """
        Evaluate anomaly detection performance.
        Converts multiclass y_test to binary (0=normal, 1=attack).
        """
        logger.info("Evaluating anomaly detector...")
        preds_raw = self.predict(X_test)  # 1=normal, -1=anomaly
        preds_binary = np.where(preds_raw == -1, 1, 0)

        # y_test: assume 0 = BENIGN, anything else = attack
        y_binary = np.where(y_test == 0, 0, 1)

        f1 = f1_score(y_binary, preds_binary, average="binary", zero_division=0)
        report = classification_report(y_binary, preds_binary,
                                       target_names=["Normal", "Anomaly"],
                                       zero_division=0)

        logger.info(f"F1-Score (binary): {f1:.4f}")
        logger.info(f"\nClassification Report:\n{report}")

        try:
            scores = self.anomaly_scores(X_test)
            auc = roc_auc_score(y_binary, scores)
            logger.info(f"ROC-AUC: {auc:.4f}")
        except Exception:
            pass

        return {"f1": f1, "report": report}

    # ─────────────────────────────────────────────
    # Persistence
    # ─────────────────────────────────────────────

    def save(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump(self, f)
        logger.info(f"Anomaly detector saved to: {path}")

    @staticmethod
    def load(path: str) -> "AnomalyDetector":
        with open(path, "rb") as f:
            obj = pickle.load(f)
        logger.info(f"Anomaly detector loaded from: {path}")
        return obj
