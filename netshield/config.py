from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import List, Optional

import yaml


@dataclass
class NetworkConfig:
    interface: str = "eth0"
    bpf_filter: str = ""
    promiscuous: bool = False


@dataclass
class DetectionConfig:
    window_size: int = 10
    model_path: str = "models/netshield_model.h5"
    ml_threshold: float = 0.7
    rule_threshold: float = 0.8
    ensemble_ml_weight: float = 0.6
    ensemble_rule_weight: float = 0.4


@dataclass
class MitigationConfig:
    auto_block: bool = True
    block_duration: int = 3600
    whitelist: List[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])


@dataclass
class RedisConfig:
    host: str = "localhost"
    port: int = 6379
    db: int = 0
    password: Optional[str] = None
    event_queue_key: str = "netshield:events"
    blocklist_key: str = "netshield:blocklist"


@dataclass
class LoggingConfig:
    level: str = "INFO"
    file: str = "logs/netshield.log"
    json_format: bool = True
    max_bytes: int = 10485760
    backup_count: int = 5


@dataclass
class ThresholdConfig:
    port_scan_unique_ports: int = 20
    port_scan_window: int = 10
    ddos_packet_rate: int = 1000
    ddos_byte_rate: int = 10485760
    brute_force_ports: List[int] = field(
        default_factory=lambda: [22, 21, 3389, 5900, 23, 3306, 5432]
    )
    brute_force_attempts: int = 10
    syn_flood_ratio: float = 0.9
    syn_flood_rate: int = 500
    icmp_flood_rate: int = 100
    udp_flood_rate: int = 500


@dataclass
class Config:
    network: NetworkConfig = field(default_factory=NetworkConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    mitigation: MitigationConfig = field(default_factory=MitigationConfig)
    redis: RedisConfig = field(default_factory=RedisConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    thresholds: ThresholdConfig = field(default_factory=ThresholdConfig)

    @classmethod
    def from_yaml(cls, path: str) -> Config:
        if not os.path.exists(path):
            return cls()
        with open(path, "r") as f:
            data = yaml.safe_load(f) or {}
        cfg = cls()
        if "network" in data:
            cfg.network = NetworkConfig(**data["network"])
        if "detection" in data:
            cfg.detection = DetectionConfig(**data["detection"])
        if "mitigation" in data:
            cfg.mitigation = MitigationConfig(**data["mitigation"])
        if "redis" in data:
            cfg.redis = RedisConfig(**data["redis"])
        if "logging" in data:
            cfg.logging = LoggingConfig(**data["logging"])
        if "thresholds" in data:
            cfg.thresholds = ThresholdConfig(**data["thresholds"])
        return cfg


_config: Optional[Config] = None


def get_config() -> Config:
    global _config
    if _config is None:
        _config = Config.from_yaml("config/netshield.yaml")
    return _config


def set_config(config: Config) -> None:
    global _config
    _config = config
