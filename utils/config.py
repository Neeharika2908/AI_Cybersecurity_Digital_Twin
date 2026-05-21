"""
utils/config.py
=================
YAML configuration loader with defaults and validation.
"""

import logging
import yaml
from pathlib import Path

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────
# Default configuration (used as fallback)
# ─────────────────────────────────────────────

DEFAULT_CONFIG = {
    "dataset": {
        "path": "datasets/network_traffic.csv",
        "target_column": "label",
        "test_size": 0.2,
        "random_state": 42,
        "drop_columns": [],
    },
    "preprocessing": {
        "scale_method": "standard",
        "handle_missing": "median",
        "encode_categoricals": True,
        "balance_classes": True,
        "feature_selection": {
            "enabled": False,
            "method": "importance",
            "n_features": 20,
        },
    },
    "anomaly_detector": {
        "algorithm": "isolation_forest",
        "contamination": 0.05,
        "n_estimators": 200,
        "random_state": 42,
        "autoencoder": {
            "encoding_dim": 16,
            "epochs": 50,
            "batch_size": 64,
            "threshold_percentile": 95,
        },
    },
    "threat_classifier": {
        "algorithm": "random_forest",
        "n_estimators": 300,
        "max_depth": 10,
        "random_state": 42,
        "xgboost": {
            "learning_rate": 0.05,
            "n_estimators": 500,
            "max_depth": 8,
            "subsample": 0.8,
        },
    },
    "simulation": {
        "network_nodes": 50,
        "simulation_duration_seconds": 300,
        "attack_scenarios": [
            "port_scan", "brute_force", "ddos",
            "sql_injection", "mitm", "ransomware", "insider_threat"
        ],
        "output_path": "results/simulation_report.json",
        "seed": 42,
    },
    "dashboard": {
        "host": "0.0.0.0",
        "port": 8050,
        "debug": False,
        "update_interval_ms": 2000,
        "theme": "dark",
    },
    "logging": {
        "level": "INFO",
        "log_file": "results/run.log",
    },
}


# ─────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────

def load_config(path: str = "config.yaml") -> dict:
    """
    Load configuration from a YAML file, merging with defaults.

    Args:
        path: Path to the YAML configuration file.

    Returns:
        Merged configuration dictionary.
    """
    config = _deep_copy(DEFAULT_CONFIG)

    if Path(path).exists():
        try:
            with open(path, "r", encoding="utf-8") as f:
                user_cfg = yaml.safe_load(f) or {}
            config = _deep_merge(config, user_cfg)
            logger.info(f"Configuration loaded from: {path}")
        except yaml.YAMLError as e:
            logger.error(f"Failed to parse config file: {e}. Using defaults.")
    else:
        logger.warning(f"Config file not found: {path}. Using default configuration.")

    return config


def save_config(config: dict, path: str = "config.yaml"):
    """Save a configuration dictionary to a YAML file."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        yaml.dump(config, f, default_flow_style=False, allow_unicode=True)
    logger.info(f"Configuration saved to: {path}")


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge override dict into base dict."""
    result = base.copy()
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def _deep_copy(d: dict) -> dict:
    """Create a deep copy of a nested dict."""
    import copy
    return copy.deepcopy(d)
