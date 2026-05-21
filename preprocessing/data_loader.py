"""
preprocessing/data_loader.py
==============================
Handles dataset loading, cleaning, feature engineering,
class balancing, and train/test splitting.
"""

import logging
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, MinMaxScaler, RobustScaler, LabelEncoder
from sklearn.impute import SimpleImputer
from sklearn.feature_selection import SelectKBest, mutual_info_classif
from imblearn.over_sampling import SMOTE

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
# Dataset Loading
# ─────────────────────────────────────────────

def load_dataset(path: str) -> pd.DataFrame:
    """Load a network traffic dataset from a CSV file."""
    logger.info(f"Loading dataset from: {path}")
    try:
        df = pd.read_csv(path, low_memory=False)
        logger.info(f"Dataset loaded: {df.shape[0]} rows, {df.shape[1]} columns")
        _log_class_distribution(df)
        return df
    except FileNotFoundError:
        logger.warning(f"Dataset not found at {path}. Generating synthetic data...")
        return generate_synthetic_dataset()


def generate_synthetic_dataset(n_samples: int = 5000) -> pd.DataFrame:
    """Generate a synthetic network traffic dataset for testing."""
    logger.info(f"Generating synthetic dataset with {n_samples} samples...")
    np.random.seed(42)

    n = n_samples
    labels = np.random.choice(
        ["BENIGN", "DDoS", "PortScan", "BruteForce", "SQLInjection"],
        size=n,
        p=[0.6, 0.15, 0.10, 0.10, 0.05]
    )

    df = pd.DataFrame({
        "duration":           np.random.exponential(5, n),
        "protocol_type":      np.random.choice(["tcp", "udp", "icmp"], n),
        "src_port":           np.random.randint(1024, 65535, n),
        "dst_port":           np.random.randint(1, 1024, n),
        "src_bytes":          np.random.randint(0, 100000, n),
        "dst_bytes":          np.random.randint(0, 50000, n),
        "packet_count":       np.random.randint(1, 1000, n),
        "flag_syn":           np.random.randint(0, 2, n),
        "flag_ack":           np.random.randint(0, 2, n),
        "flag_rst":           np.random.randint(0, 2, n),
        "ttl":                np.random.randint(32, 128, n),
        "flow_duration":      np.random.exponential(100, n),
        "fwd_packets":        np.random.randint(0, 500, n),
        "bwd_packets":        np.random.randint(0, 500, n),
        "fwd_packet_length":  np.random.randint(0, 1500, n),
        "bwd_packet_length":  np.random.randint(0, 1500, n),
        "label":              labels,
    })

    # Inject some NaN values to test imputation
    for col in ["duration", "src_bytes", "ttl"]:
        df.loc[np.random.choice(df.index, size=50, replace=False), col] = np.nan

    logger.info(f"Synthetic dataset generated: {df.shape}")
    return df


# ─────────────────────────────────────────────
# Preprocessing Pipeline
# ─────────────────────────────────────────────

def preprocess(df: pd.DataFrame, config: dict):
    """
    Full preprocessing pipeline:
      1. Drop irrelevant columns
      2. Handle missing values
      3. Encode categoricals
      4. Scale features
      5. Balance classes (SMOTE)
      6. Feature selection
      7. Train/test split
    """
    cfg = config.get("preprocessing", {})
    dataset_cfg = config.get("dataset", {})

    target_col = dataset_cfg.get("target_column", "label")
    drop_cols = dataset_cfg.get("drop_columns", [])
    test_size = dataset_cfg.get("test_size", 0.2)
    random_state = dataset_cfg.get("random_state", 42)

    logger.info("Starting preprocessing pipeline...")

    # Step 1: Drop unused columns
    cols_to_drop = [c for c in drop_cols if c in df.columns]
    if cols_to_drop:
        df = df.drop(columns=cols_to_drop)
        logger.info(f"Dropped columns: {cols_to_drop}")

    # Step 2: Separate features and target
    X = df.drop(columns=[target_col])
    y = df[target_col]

    # Step 3: Encode target labels
    le = LabelEncoder()
    y_encoded = le.fit_transform(y.astype(str))
    logger.info(f"Classes: {dict(enumerate(le.classes_))}")

    # Step 4: Encode categoricals
    if cfg.get("encode_categoricals", True):
        X = _encode_categoricals(X)

    # Step 5: Handle missing values
    strategy = cfg.get("handle_missing", "median")
    if strategy != "drop":
        imputer = SimpleImputer(strategy=strategy)
        X = pd.DataFrame(imputer.fit_transform(X), columns=X.columns)
    else:
        X = X.dropna()
        y_encoded = y_encoded[X.index]

    # Step 6: Scale features
    X_scaled = _scale_features(X, method=cfg.get("scale_method", "standard"))

    # Step 7: Train/test split (before SMOTE to avoid data leakage)
    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y_encoded, test_size=test_size,
        random_state=random_state, stratify=y_encoded
    )

    # Step 8: Balance classes with SMOTE (only on train set)
    if cfg.get("balance_classes", True):
        X_train, y_train = _balance_classes(X_train, y_train, random_state)

    # Step 9: Feature selection
    fs_cfg = cfg.get("feature_selection", {})
    if fs_cfg.get("enabled", False):
        n_features = fs_cfg.get("n_features", 20)
        X_train, X_test = _select_features(X_train, y_train, X_test, n_features)

    logger.info(
        f"Preprocessing complete — Train: {X_train.shape}, Test: {X_test.shape}"
    )
    return X_train, X_test, y_train, y_test


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def _encode_categoricals(X: pd.DataFrame) -> pd.DataFrame:
    """One-hot encode string / object columns."""
    cat_cols = X.select_dtypes(include=["object", "category"]).columns.tolist()
    if cat_cols:
        X = pd.get_dummies(X, columns=cat_cols, drop_first=True)
        logger.info(f"One-hot encoded columns: {cat_cols}")
    return X


def _scale_features(X: pd.DataFrame, method: str = "standard") -> np.ndarray:
    """Scale numeric features."""
    scalers = {
        "standard": StandardScaler(),
        "minmax":   MinMaxScaler(),
        "robust":   RobustScaler(),
    }
    scaler = scalers.get(method, StandardScaler())
    logger.info(f"Scaling features with: {method}")
    return scaler.fit_transform(X)


def _balance_classes(X_train, y_train, random_state: int = 42):
    """Apply SMOTE to balance imbalanced classes."""
    logger.info("Applying SMOTE for class balancing...")
    try:
        smote = SMOTE(random_state=random_state)
        X_res, y_res = smote.fit_resample(X_train, y_train)
        logger.info(f"After SMOTE — samples: {X_res.shape[0]}")
        return X_res, y_res
    except Exception as e:
        logger.warning(f"SMOTE failed: {e}. Skipping balancing.")
        return X_train, y_train


def _select_features(X_train, y_train, X_test, n_features: int):
    """Select top N features using mutual information."""
    n_features = min(n_features, X_train.shape[1])
    logger.info(f"Selecting top {n_features} features via mutual information...")
    selector = SelectKBest(mutual_info_classif, k=n_features)
    X_train_sel = selector.fit_transform(X_train, y_train)
    X_test_sel = selector.transform(X_test)
    return X_train_sel, X_test_sel


def _log_class_distribution(df: pd.DataFrame, target_col: str = "label"):
    """Log class distribution statistics."""
    if target_col in df.columns:
        dist = df[target_col].value_counts()
        logger.info(f"Class distribution:\n{dist.to_string()}")
