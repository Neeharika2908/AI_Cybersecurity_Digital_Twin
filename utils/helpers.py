"""
utils/helpers.py
==================
General-purpose utility functions used across the project.
"""

import json
import logging
import hashlib
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from functools import wraps

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
# File I/O Helpers
# ─────────────────────────────────────────────

def save_json(data: Any, path: str, indent: int = 2):
    """Save a Python object as a JSON file."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=indent, default=str)
    logger.debug(f"Saved JSON: {path}")


def load_json(path: str) -> Any:
    """Load a JSON file and return the parsed object."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    logger.debug(f"Loaded JSON: {path}")
    return data


def ensure_dirs(*paths: str):
    """Create directories if they don't exist."""
    for p in paths:
        Path(p).mkdir(parents=True, exist_ok=True)


# ─────────────────────────────────────────────
# Data Utilities
# ─────────────────────────────────────────────

def flatten_dict(d: dict, parent_key: str = "", sep: str = ".") -> dict:
    """Flatten a nested dictionary into dot-notation keys."""
    items = {}
    for k, v in d.items():
        new_key = f"{parent_key}{sep}{k}" if parent_key else k
        if isinstance(v, dict):
            items.update(flatten_dict(v, new_key, sep=sep))
        else:
            items[new_key] = v
    return items


def hash_file(path: str, algorithm: str = "sha256") -> str:
    """Compute the hash of a file."""
    h = hashlib.new(algorithm)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


# ─────────────────────────────────────────────
# Timing & Profiling
# ─────────────────────────────────────────────

def timer(func):
    """Decorator: log the execution time of a function."""
    @wraps(func)
    def wrapper(*args, **kwargs):
        start = time.perf_counter()
        result = func(*args, **kwargs)
        elapsed = time.perf_counter() - start
        logger.info(f"{func.__qualname__} completed in {elapsed:.3f}s")
        return result
    return wrapper


class Stopwatch:
    """Simple context-manager stopwatch."""
    def __enter__(self):
        self._start = time.perf_counter()
        return self

    def __exit__(self, *args):
        self.elapsed = time.perf_counter() - self._start

    def __str__(self):
        return f"{self.elapsed:.3f}s"


# ─────────────────────────────────────────────
# Network / IP Utilities
# ─────────────────────────────────────────────

def is_private_ip(ip: str) -> bool:
    """Return True if an IP address is in a private RFC1918 range."""
    import ipaddress
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def ip_to_int(ip: str) -> int:
    """Convert a dotted-decimal IP to an integer."""
    import ipaddress
    return int(ipaddress.ip_address(ip))


# ─────────────────────────────────────────────
# Display Utilities
# ─────────────────────────────────────────────

def print_banner():
    """Print a styled project banner to the console."""
    banner = r"""
  ╔══════════════════════════════════════════════════════════╗
  ║     🛡️  AI Cybersecurity Digital Twin                   ║
  ║     Threat Detection · Simulation · Monitoring          ║
  ╚══════════════════════════════════════════════════════════╝
    """
    print(banner)


def format_bytes(n_bytes: int) -> str:
    """Format a byte count as a human-readable string."""
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if n_bytes < 1024:
            return f"{n_bytes:.2f} {unit}"
        n_bytes /= 1024
    return f"{n_bytes:.2f} PB"
