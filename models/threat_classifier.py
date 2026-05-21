"""
models/threat_classifier.py
==============================
Supervised multi-class threat classification using:
  - Random Forest (default)
  - XGBoost
  - LightGBM
"""

import logging
import pickle
import json
import numpy as np
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report, confusion_matrix,
    accuracy_score, f1_score
)

logger = logging.getLogger(__name__)


class ThreatClassifier:
    """
    Multi-class classifier to identify attack type from network traffic features.
    Supports Random Forest, XGBoost, and LightGBM backends.
    """

    ALGORITHMS = ["random_forest", "xgboost", "lightgbm"]

    def __init__(self, config: dict):
        cfg = config.get("threat_classifier", {})
        self.algorithm = cfg.get("algorithm", "random_forest")
        self.n_estimators = cfg.get("n_estimators", 300)
        self.max_depth = cfg.get("max_depth", 10)
        self.random_state = cfg.get("random_state", 42)
        self.xgb_cfg = cfg.get("xgboost", {})
        self.model = None
        self.feature_importances_ = None
        logger.info(f"ThreatClassifier initialised — algorithm: {self.algorithm}")

    # ─────────────────────────────────────────────
    # Training
    # ─────────────────────────────────────────────

    def train(self, X_train: np.ndarray, y_train: np.ndarray):
        """Fit the threat classification model."""
        logger.info(
            f"Training {self.algorithm} on {X_train.shape[0]} samples, "
            f"{len(np.unique(y_train))} classes..."
        )

        if self.algorithm == "random_forest":
            self._train_random_forest(X_train, y_train)
        elif self.algorithm == "xgboost":
            self._train_xgboost(X_train, y_train)
        elif self.algorithm == "lightgbm":
            self._train_lightgbm(X_train, y_train)
        else:
            raise ValueError(f"Unknown algorithm: {self.algorithm}. "
                             f"Choose from {self.ALGORITHMS}")

        if hasattr(self.model, "feature_importances_"):
            self.feature_importances_ = self.model.feature_importances_

        logger.info("Training complete.")

    def _train_random_forest(self, X, y):
        self.model = RandomForestClassifier(
            n_estimators=self.n_estimators,
            max_depth=self.max_depth,
            random_state=self.random_state,
            n_jobs=-1,
            class_weight="balanced"
        )
        self.model.fit(X, y)

    def _train_xgboost(self, X, y):
        try:
            import xgboost as xgb
        except ImportError:
            logger.warning("XGBoost not installed. Falling back to Random Forest.")
            self._train_random_forest(X, y)
            return

        cfg = self.xgb_cfg
        self.model = xgb.XGBClassifier(
            n_estimators=cfg.get("n_estimators", 500),
            max_depth=cfg.get("max_depth", 8),
            learning_rate=cfg.get("learning_rate", 0.05),
            subsample=cfg.get("subsample", 0.8),
            use_label_encoder=False,
            eval_metric="mlogloss",
            random_state=self.random_state,
            n_jobs=-1
        )
        self.model.fit(X, y)

    def _train_lightgbm(self, X, y):
        try:
            import lightgbm as lgb
        except ImportError:
            logger.warning("LightGBM not installed. Falling back to Random Forest.")
            self._train_random_forest(X, y)
            return

        self.model = lgb.LGBMClassifier(
            n_estimators=self.n_estimators,
            max_depth=self.max_depth,
            random_state=self.random_state,
            n_jobs=-1,
            class_weight="balanced",
            verbose=-1
        )
        self.model.fit(X, y)

    # ─────────────────────────────────────────────
    # Prediction
    # ─────────────────────────────────────────────

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict attack class labels."""
        if self.model is None:
            raise RuntimeError("Model not trained. Call train() first.")
        return self.model.predict(X)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Return class probabilities."""
        if hasattr(self.model, "predict_proba"):
            return self.model.predict_proba(X)
        raise AttributeError(f"{self.algorithm} does not support predict_proba")

    # ─────────────────────────────────────────────
    # Evaluation
    # ─────────────────────────────────────────────

    def evaluate(self, X_test: np.ndarray, y_test: np.ndarray) -> dict:
        """Evaluate model performance and log detailed metrics."""
        logger.info("Evaluating threat classifier...")
        preds = self.predict(X_test)

        acc = accuracy_score(y_test, preds)
        f1_macro = f1_score(y_test, preds, average="macro", zero_division=0)
        f1_weighted = f1_score(y_test, preds, average="weighted", zero_division=0)
        report = classification_report(y_test, preds, zero_division=0)
        cm = confusion_matrix(y_test, preds)

        logger.info(f"Accuracy:    {acc:.4f}")
        logger.info(f"F1 (macro):  {f1_macro:.4f}")
        logger.info(f"F1 (weighted): {f1_weighted:.4f}")
        logger.info(f"\nClassification Report:\n{report}")
        logger.info(f"Confusion Matrix:\n{cm}")

        metrics = {
            "accuracy": acc,
            "f1_macro": f1_macro,
            "f1_weighted": f1_weighted,
            "report": report,
            "confusion_matrix": cm.tolist()
        }

        # Save metrics to results
        Path("results").mkdir(exist_ok=True)
        with open("results/evaluation_metrics.json", "w") as fp:
            json.dump(
                {k: v for k, v in metrics.items() if k != "report"},
                fp, indent=2
            )

        return metrics

    # ─────────────────────────────────────────────
    # Persistence
    # ─────────────────────────────────────────────

    def save(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump(self, f)
        logger.info(f"Threat classifier saved to: {path}")

    @staticmethod
    def load(path: str) -> "ThreatClassifier":
        with open(path, "rb") as f:
            obj = pickle.load(f)
        logger.info(f"Threat classifier loaded from: {path}")
        return obj
