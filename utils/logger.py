"""
utils/logger.py
=================
Centralised logging setup for the entire project.
Uses Python's built-in logging with optional file handler.
"""

import logging
import sys
from pathlib import Path


def setup_logger(
    name: str,
    level: str = "INFO",
    log_file: str = None,
    fmt: str = None
) -> logging.Logger:
    """
    Configure and return a logger instance.

    Args:
        name:       Logger name (usually __name__).
        level:      Logging level string (DEBUG, INFO, WARNING, ERROR, CRITICAL).
        log_file:   Optional path to write logs to a file.
        fmt:        Optional custom format string.

    Returns:
        Configured logging.Logger instance.
    """
    if fmt is None:
        fmt = "[%(asctime)s] %(levelname)-8s %(name)-30s — %(message)s"

    logger = logging.getLogger(name)

    # Avoid adding duplicate handlers
    if logger.handlers:
        return logger

    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    formatter = logging.Formatter(fmt, datefmt="%Y-%m-%d %H:%M:%S")

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    # File handler (optional)
    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def configure_root_logger(config: dict):
    """Configure the root logger from a config dict."""
    log_cfg = config.get("logging", {})
    level = log_cfg.get("level", "INFO")
    log_file = log_cfg.get("log_file", None)

    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="[%(asctime)s] %(levelname)-8s %(name)s — %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[logging.StreamHandler(sys.stdout)]
    )

    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter(
            "[%(asctime)s] %(levelname)-8s %(name)s — %(message)s"
        ))
        logging.getLogger().addHandler(file_handler)
