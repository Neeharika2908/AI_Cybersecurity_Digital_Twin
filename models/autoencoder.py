"""
models/autoencoder.py
=======================
Keras-based autoencoder for reconstruction-error anomaly detection.
"""

import logging
import numpy as np

logger = logging.getLogger(__name__)


def build_autoencoder(input_dim: int, encoding_dim: int = 16):
    """
    Build and compile a symmetric autoencoder.

    Args:
        input_dim:    Number of input features.
        encoding_dim: Size of the bottleneck layer.

    Returns:
        (autoencoder model, encoder model)
    """
    try:
        from tensorflow import keras
        from tensorflow.keras import layers
    except ImportError:
        raise ImportError("TensorFlow/Keras is required for the autoencoder model. "
                          "Install with: pip install tensorflow")

    # ── Encoder ──────────────────────────────────
    inputs = keras.Input(shape=(input_dim,), name="encoder_input")
    x = layers.Dense(128, activation="relu")(inputs)
    x = layers.BatchNormalization()(x)
    x = layers.Dropout(0.2)(x)
    x = layers.Dense(64, activation="relu")(x)
    x = layers.BatchNormalization()(x)
    encoded = layers.Dense(encoding_dim, activation="relu", name="latent_space")(x)

    # ── Decoder ──────────────────────────────────
    x = layers.Dense(64, activation="relu")(encoded)
    x = layers.BatchNormalization()(x)
    x = layers.Dense(128, activation="relu")(x)
    x = layers.BatchNormalization()(x)
    decoded = layers.Dense(input_dim, activation="linear", name="decoder_output")(x)

    # ── Models ───────────────────────────────────
    autoencoder = keras.Model(inputs, decoded, name="autoencoder")
    encoder = keras.Model(inputs, encoded, name="encoder")

    autoencoder.compile(
        optimizer=keras.optimizers.Adam(learning_rate=1e-3),
        loss="mse"
    )

    logger.info(
        f"Autoencoder built — input: {input_dim}, "
        f"encoding: {encoding_dim}, params: {autoencoder.count_params():,}"
    )
    return autoencoder, encoder
