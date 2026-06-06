#!/usr/bin/env python3
"""
Train the NetShield neural-network threat classifier.

Generates synthetic traffic flow data for each attack class and trains
a dense neural network saved as netshield_model.h5 (+ _scaler.npz).

Usage:
    python models/train.py
    python models/train.py --epochs 100 --samples 100000
"""
from __future__ import annotations

import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import click
import numpy as np
from sklearn.metrics import classification_report, accuracy_score
from sklearn.model_selection import train_test_split

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)

THREAT_CLASSES = [
    "normal",       # 0
    "port_scan",    # 1
    "ddos",         # 2
    "brute_force",  # 3
    "syn_flood",    # 4
    "icmp_flood",   # 5
    "udp_flood",    # 6
]

# Feature vector layout (must match FlowFeatures.to_vector())
# [0]  packet_count      [1]  byte_count        [2]  unique_dst_ips
# [3]  unique_dst_ports  [4]  syn_count         [5]  ack_count
# [6]  fin_count         [7]  rst_count         [8]  icmp_count
# [9]  udp_count         [10] tcp_count         [11] avg_packet_size
# [12] max_packet_size   [13] packet_rate       [14] byte_rate
# [15] port_entropy      [16] ip_entropy        [17] syn_ratio
# [18] ack_ratio         [19] brute_force_port_hits
FEATURE_DIM = 20


def _rng_int(lo, hi, n):
    return np.random.randint(lo, hi + 1, n).astype(np.float32)


def _rng_float(lo, hi, n):
    return np.random.uniform(lo, hi, n).astype(np.float32)


def generate_normal(n: int) -> np.ndarray:
    d = np.zeros((n, FEATURE_DIM), dtype=np.float32)
    d[:, 0]  = _rng_int(1, 50, n)
    d[:, 1]  = _rng_int(100, 50_000, n)
    d[:, 2]  = _rng_int(1, 5, n)
    d[:, 3]  = _rng_int(1, 8, n)
    d[:, 4]  = _rng_int(0, 5, n)
    d[:, 5]  = _rng_int(0, 20, n)
    d[:, 6]  = _rng_int(0, 3, n)
    d[:, 7]  = _rng_int(0, 2, n)
    d[:, 8]  = _rng_int(0, 2, n)
    d[:, 9]  = _rng_int(0, 5, n)
    d[:, 10] = _rng_int(1, 30, n)
    d[:, 11] = _rng_float(200, 1_400, n)
    d[:, 12] = _rng_float(500, 1_500, n)
    d[:, 13] = _rng_float(0.1, 10, n)
    d[:, 14] = _rng_float(100, 10_000, n)
    d[:, 15] = _rng_float(0, 2, n)
    d[:, 16] = _rng_float(0, 1, n)
    d[:, 17] = _rng_float(0.1, 0.6, n)
    d[:, 18] = _rng_float(0.4, 0.9, n)
    d[:, 19] = _rng_int(0, 2, n)
    return d


def generate_port_scan(n: int) -> np.ndarray:
    d = np.zeros((n, FEATURE_DIM), dtype=np.float32)
    d[:, 0]  = _rng_int(50, 500, n)
    d[:, 1]  = _rng_int(2_500, 25_000, n)
    d[:, 2]  = _rng_int(1, 3, n)
    d[:, 3]  = _rng_int(50, 1_000, n)      # KEY: many unique ports
    d[:, 4]  = _rng_int(50, 500, n)
    d[:, 5]  = _rng_int(0, 10, n)
    d[:, 6]  = _rng_int(0, 5, n)
    d[:, 7]  = _rng_int(0, 5, n)
    d[:, 8]  = _rng_int(0, 2, n)
    d[:, 9]  = _rng_int(0, 5, n)
    d[:, 10] = _rng_int(50, 500, n)
    d[:, 11] = _rng_float(40, 80, n)
    d[:, 12] = _rng_float(60, 100, n)
    d[:, 13] = _rng_float(10, 200, n)
    d[:, 14] = _rng_float(500, 20_000, n)
    d[:, 15] = _rng_float(4.0, 6.0, n)    # KEY: high port entropy
    d[:, 16] = _rng_float(0, 0.5, n)
    d[:, 17] = _rng_float(0.8, 1.0, n)    # KEY: high SYN ratio
    d[:, 18] = _rng_float(0.0, 0.2, n)
    d[:, 19] = _rng_int(0, 3, n)
    return d


def generate_ddos(n: int) -> np.ndarray:
    d = np.zeros((n, FEATURE_DIM), dtype=np.float32)
    d[:, 0]  = _rng_int(1_000, 10_000, n)
    d[:, 1]  = _rng_int(1_000_000, 100_000_000, n)
    d[:, 2]  = _rng_int(1, 3, n)
    d[:, 3]  = _rng_int(1, 5, n)
    d[:, 4]  = _rng_int(0, 50, n)
    d[:, 5]  = _rng_int(500, 5_000, n)
    d[:, 6]  = _rng_int(0, 20, n)
    d[:, 7]  = _rng_int(0, 20, n)
    d[:, 8]  = _rng_int(0, 50, n)
    d[:, 9]  = _rng_int(200, 3_000, n)
    d[:, 10] = _rng_int(200, 3_000, n)
    d[:, 11] = _rng_float(1_000, 1_500, n)  # KEY: large packets
    d[:, 12] = _rng_float(1_400, 1_500, n)
    d[:, 13] = _rng_float(500, 5_000, n)    # KEY: very high rate
    d[:, 14] = _rng_float(1_000_000, 50_000_000, n)
    d[:, 15] = _rng_float(0, 1, n)
    d[:, 16] = _rng_float(0, 0.5, n)
    d[:, 17] = _rng_float(0.1, 0.5, n)
    d[:, 18] = _rng_float(0.5, 0.9, n)
    d[:, 19] = _rng_int(0, 5, n)
    return d


def generate_brute_force(n: int) -> np.ndarray:
    d = np.zeros((n, FEATURE_DIM), dtype=np.float32)
    d[:, 0]  = _rng_int(20, 200, n)
    d[:, 1]  = _rng_int(1_000, 30_000, n)
    d[:, 2]  = _rng_int(1, 2, n)
    d[:, 3]  = _rng_int(1, 3, n)            # very few ports (SSH/RDP)
    d[:, 4]  = _rng_int(20, 200, n)
    d[:, 5]  = _rng_int(10, 100, n)
    d[:, 6]  = _rng_int(10, 100, n)
    d[:, 7]  = _rng_int(0, 20, n)
    d[:, 8]  = _rng_int(0, 2, n)
    d[:, 9]  = _rng_int(0, 5, n)
    d[:, 10] = _rng_int(20, 200, n)
    d[:, 11] = _rng_float(100, 400, n)
    d[:, 12] = _rng_float(200, 600, n)
    d[:, 13] = _rng_float(5, 50, n)
    d[:, 14] = _rng_float(500, 20_000, n)
    d[:, 15] = _rng_float(0, 0.5, n)
    d[:, 16] = _rng_float(0, 0.3, n)
    d[:, 17] = _rng_float(0.5, 0.9, n)
    d[:, 18] = _rng_float(0.1, 0.5, n)
    d[:, 19] = _rng_int(15, 200, n)         # KEY: high brute-force port hits
    return d


def generate_syn_flood(n: int) -> np.ndarray:
    d = np.zeros((n, FEATURE_DIM), dtype=np.float32)
    d[:, 0]  = _rng_int(500, 5_000, n)
    d[:, 1]  = _rng_int(25_000, 250_000, n)
    d[:, 2]  = _rng_int(1, 3, n)
    d[:, 3]  = _rng_int(1, 5, n)
    d[:, 4]  = _rng_int(500, 5_000, n)     # KEY: massive SYN count
    d[:, 5]  = _rng_int(0, 20, n)          # KEY: almost no ACK
    d[:, 6]  = _rng_int(0, 5, n)
    d[:, 7]  = _rng_int(0, 5, n)
    d[:, 8]  = _rng_int(0, 2, n)
    d[:, 9]  = _rng_int(0, 5, n)
    d[:, 10] = _rng_int(500, 5_000, n)
    d[:, 11] = _rng_float(40, 80, n)
    d[:, 12] = _rng_float(60, 100, n)
    d[:, 13] = _rng_float(200, 2_000, n)
    d[:, 14] = _rng_float(10_000, 200_000, n)
    d[:, 15] = _rng_float(0, 1, n)
    d[:, 16] = _rng_float(0, 0.5, n)
    d[:, 17] = _rng_float(0.92, 1.0, n)   # KEY: SYN ratio near 1.0
    d[:, 18] = _rng_float(0.0, 0.04, n)   # KEY: ACK ratio near 0
    d[:, 19] = _rng_int(0, 5, n)
    return d


def generate_icmp_flood(n: int) -> np.ndarray:
    d = np.zeros((n, FEATURE_DIM), dtype=np.float32)
    d[:, 0]  = _rng_int(200, 2_000, n)
    d[:, 1]  = _rng_int(20_000, 200_000, n)
    d[:, 2]  = _rng_int(1, 3, n)
    d[:, 8]  = _rng_int(200, 2_000, n)    # KEY: massive ICMP count
    d[:, 11] = _rng_float(64, 128, n)
    d[:, 12] = _rng_float(64, 256, n)
    d[:, 13] = _rng_float(100, 1_000, n)
    d[:, 14] = _rng_float(8_000, 128_000, n)
    d[:, 16] = _rng_float(0, 0.5, n)
    return d


def generate_udp_flood(n: int) -> np.ndarray:
    d = np.zeros((n, FEATURE_DIM), dtype=np.float32)
    d[:, 0]  = _rng_int(500, 5_000, n)
    d[:, 1]  = _rng_int(500_000, 50_000_000, n)
    d[:, 2]  = _rng_int(1, 3, n)
    d[:, 3]  = _rng_int(1, 10, n)
    d[:, 9]  = _rng_int(500, 5_000, n)    # KEY: massive UDP count
    d[:, 11] = _rng_float(500, 1_400, n)
    d[:, 12] = _rng_float(800, 1_500, n)
    d[:, 13] = _rng_float(200, 3_000, n)
    d[:, 14] = _rng_float(200_000, 10_000_000, n)
    d[:, 15] = _rng_float(0, 2, n)
    d[:, 16] = _rng_float(0, 0.5, n)
    return d


GENERATORS = [
    generate_normal,
    generate_port_scan,
    generate_ddos,
    generate_brute_force,
    generate_syn_flood,
    generate_icmp_flood,
    generate_udp_flood,
]


@click.command()
@click.option("--epochs", default=50, show_default=True, help="Training epochs.")
@click.option("--samples", default=50_000, show_default=True, help="Samples per class.")
@click.option("--output", default="models/netshield_model.h5", show_default=True)
def main(epochs: int, samples: int, output: str) -> None:
    """Generate synthetic data and train the threat classifier."""
    logger.info(f"Generating {samples:,} samples × {len(GENERATORS)} classes…")

    X_parts, y_parts = [], []
    for cls_idx, gen_fn in enumerate(GENERATORS):
        X_cls = gen_fn(samples)
        # Small multiplicative noise for robustness
        noise = np.random.normal(0, 0.02, X_cls.shape).astype(np.float32)
        X_cls = np.clip(X_cls * (1 + noise), 0, None)
        X_parts.append(X_cls)
        y_parts.append(np.full(samples, cls_idx, dtype=np.int32))

    X = np.vstack(X_parts)
    y = np.concatenate(y_parts)

    # Standardise
    mean = X.mean(axis=0)
    std  = X.std(axis=0)
    std[std == 0] = 1.0
    X_norm = (X - mean) / std

    X_train, X_test, y_train, y_test = train_test_split(
        X_norm, y, test_size=0.2, stratify=y, random_state=42
    )
    logger.info(f"Train={len(X_train):,}  Test={len(X_test):,}")

    from netshield.detection.model import ThreatModel
    model = ThreatModel(output)
    model.build()
    model.set_scaler(mean, std)

    logger.info("Training…")
    model.train(X_train, y_train, epochs=epochs)

    # Evaluate (denorm so predict() can re-normalise with the saved scaler)
    X_eval = X_test * std + mean
    preds = model.predict_batch(X_eval)
    pred_labels = [p[0] for p in preds]
    true_labels = [THREAT_CLASSES[i] for i in y_test]

    acc = accuracy_score(true_labels, pred_labels)
    logger.info(f"\nTest accuracy: {acc:.4f}")
    logger.info("\n" + classification_report(true_labels, pred_labels))

    model.save()
    logger.info(f"Model saved → {output}")


if __name__ == "__main__":
    main()
