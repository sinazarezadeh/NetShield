from __future__ import annotations

import json
import logging
import logging.handlers
import os
import time
from typing import Any, Dict, Optional


def setup_logger(
    level: str = "INFO",
    log_file: Optional[str] = None,
    json_format: bool = True,
    max_bytes: int = 10_485_760,
    backup_count: int = 5,
) -> logging.Logger:
    root = logging.getLogger("netshield")
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    if root.handlers:
        return root

    fmt = _JsonFormatter() if json_format else logging.Formatter(
        "%(asctime)s [%(levelname)-8s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    console = logging.StreamHandler()
    console.setFormatter(fmt)
    root.addHandler(console)

    if log_file:
        os.makedirs(os.path.dirname(os.path.abspath(log_file)), exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8"
        )
        fh.setFormatter(fmt)
        root.addHandler(fh)

    return root


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: Dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            entry["exc"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=False)


class ThreatEventLogger:
    """High-level threat event sink: structured log + optional Redis publish."""

    def __init__(self, redis_queue=None) -> None:
        self._log = logging.getLogger("netshield.threats")
        self._redis = redis_queue

    def log_threat(
        self,
        *,
        src_ip: str,
        threat_type: str,
        score: float,
        action: str,
        description: str,
    ) -> None:
        event: Dict[str, Any] = {
            "event": "threat",
            "src_ip": src_ip,
            "threat_type": threat_type,
            "score": round(score, 4),
            "action": action,
            "description": description,
        }
        self._log.warning(json.dumps(event))
        if self._redis:
            self._redis.publish_event(event)

    def log_block(self, *, src_ip: str, duration: int, reason: str) -> None:
        event: Dict[str, Any] = {
            "event": "block",
            "src_ip": src_ip,
            "duration_s": duration,
            "reason": reason,
        }
        self._log.warning(json.dumps(event))
        if self._redis:
            self._redis.publish_event(event)

    def log_unblock(self, *, src_ip: str, reason: str = "ttl_expired") -> None:
        event: Dict[str, Any] = {"event": "unblock", "src_ip": src_ip, "reason": reason}
        self._log.info(json.dumps(event))
        if self._redis:
            self._redis.publish_event(event)
