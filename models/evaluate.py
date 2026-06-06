#!/usr/bin/env python3
"""Evaluate the saved NetShield model on a fresh synthetic test set."""
from __future__ import annotations

import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

THREAT_CLASSES = [
    "normal", "port_scan", "ddos", "brute_force",
    "syn_flood", "icmp_flood", "udp_flood",
]


def main() -> None:
    from netshield.detection.model import ThreatModel
    from models.train import GENERATORS

    model = ThreatModel()
    if not model.load():
        logger.error("No trained model found. Run: python main.py train")
        sys.exit(1)

    samples_per_class = 5_000
    logger.info(f"Generating {samples_per_class:,} samples per class…")

    X_parts, y_parts = [], []
    for cls_idx, gen_fn in enumerate(GENERATORS):
        X_parts.append(gen_fn(samples_per_class))
        y_parts.append(np.full(samples_per_class, cls_idx, dtype=np.int32))

    X = np.vstack(X_parts).astype(np.float32)
    y = np.concatenate(y_parts)

    preds = model.predict_batch(X)
    pred_labels = [p[0] for p in preds]
    true_labels = [THREAT_CLASSES[i] for i in y]

    acc = accuracy_score(true_labels, pred_labels)
    logger.info(f"Accuracy: {acc:.4f}\n")
    print(classification_report(true_labels, pred_labels, zero_division=0))
    print("Confusion matrix:")
    print(confusion_matrix(true_labels, pred_labels))


if __name__ == "__main__":
    main()
