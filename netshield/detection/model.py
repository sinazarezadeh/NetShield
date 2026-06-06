from __future__ import annotations

import logging
import os
from typing import List, Optional, Tuple

import numpy as np

from ..features.aggregator import FEATURE_DIM

logger = logging.getLogger(__name__)

THREAT_CLASSES: List[str] = [
    "normal",
    "port_scan",
    "ddos",
    "brute_force",
    "syn_flood",
    "icmp_flood",
    "udp_flood",
]
NUM_CLASSES = len(THREAT_CLASSES)


class ThreatModel:
    def __init__(self, model_path: str = "models/netshield_model.h5") -> None:
        self._model_path = model_path
        self._model = None
        self._scaler_mean: Optional[np.ndarray] = None
        self._scaler_std: Optional[np.ndarray] = None
        self._loaded = False

    # ------------------------------------------------------------------
    # Build / Load / Save
    # ------------------------------------------------------------------

    def build(self) -> None:
        try:
            import tensorflow as tf
            inp = tf.keras.Input(shape=(FEATURE_DIM,), name="features")
            x = tf.keras.layers.Dense(128, activation="relu")(inp)
            x = tf.keras.layers.BatchNormalization()(x)
            x = tf.keras.layers.Dropout(0.3)(x)
            x = tf.keras.layers.Dense(64, activation="relu")(x)
            x = tf.keras.layers.BatchNormalization()(x)
            x = tf.keras.layers.Dropout(0.3)(x)
            x = tf.keras.layers.Dense(32, activation="relu")(x)
            out = tf.keras.layers.Dense(NUM_CLASSES, activation="softmax", name="threat_class")(x)
            self._model = tf.keras.Model(inp, out, name="NetShieldModel")
            self._model.compile(
                optimizer="adam",
                loss="sparse_categorical_crossentropy",
                metrics=["accuracy"],
            )
            logger.info("Model architecture built")
        except ImportError:
            logger.warning("TensorFlow not available — ML detection disabled")

    def load(self) -> bool:
        if not os.path.exists(self._model_path):
            logger.warning(f"No trained model at '{self._model_path}'. Run: python main.py train")
            return False
        try:
            import tensorflow as tf
            self._model = tf.keras.models.load_model(self._model_path)
            scaler_path = self._model_path.replace(".h5", "_scaler.npz")
            if os.path.exists(scaler_path):
                data = np.load(scaler_path)
                self._scaler_mean = data["mean"]
                self._scaler_std = data["std"]
            self._loaded = True
            logger.info(f"Model loaded from '{self._model_path}'")
            return True
        except Exception as exc:
            logger.error(f"Failed to load model: {exc}")
            return False

    def save(self) -> None:
        if self._model is None:
            return
        os.makedirs(os.path.dirname(os.path.abspath(self._model_path)), exist_ok=True)
        self._model.save(self._model_path)
        scaler_path = self._model_path.replace(".h5", "_scaler.npz")
        if self._scaler_mean is not None:
            np.savez(scaler_path, mean=self._scaler_mean, std=self._scaler_std)
        logger.info(f"Model saved to '{self._model_path}'")

    def set_scaler(self, mean: np.ndarray, std: np.ndarray) -> None:
        self._scaler_mean = mean
        self._scaler_std = std

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------

    def predict(self, features: List[float]) -> Tuple[str, float]:
        if self._model is None:
            return "normal", 0.0
        x = self._normalize(np.array([features], dtype=np.float32))
        probs = self._model.predict(x, verbose=0)[0]
        idx = int(np.argmax(probs))
        return THREAT_CLASSES[idx], float(probs[idx])

    def predict_batch(self, X: np.ndarray) -> List[Tuple[str, float]]:
        if self._model is None:
            return [("normal", 0.0)] * len(X)
        x = self._normalize(X.astype(np.float32))
        probs = self._model.predict(x, verbose=0)
        return [(THREAT_CLASSES[int(np.argmax(row))], float(np.max(row))) for row in probs]

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    def train(self, X: np.ndarray, y: np.ndarray, epochs: int = 50, batch_size: int = 256) -> dict:
        if self._model is None:
            self.build()
        if self._model is None:
            raise RuntimeError("TensorFlow not available")
        import tensorflow as tf
        callbacks = [
            tf.keras.callbacks.EarlyStopping(patience=5, restore_best_weights=True),
            tf.keras.callbacks.ReduceLROnPlateau(patience=3, factor=0.5, verbose=0),
        ]
        history = self._model.fit(
            X, y,
            epochs=epochs,
            batch_size=batch_size,
            validation_split=0.15,
            callbacks=callbacks,
            verbose=1,
        )
        return history.history

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _normalize(self, x: np.ndarray) -> np.ndarray:
        if self._scaler_mean is not None and self._scaler_std is not None:
            std = np.where(self._scaler_std == 0, 1.0, self._scaler_std)
            return (x - self._scaler_mean) / std
        return x

    @property
    def is_loaded(self) -> bool:
        return self._loaded
