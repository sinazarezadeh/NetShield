from __future__ import annotations

import json
import logging
import time
from typing import Any, Dict, List, Optional

from ..config import get_config

logger = logging.getLogger(__name__)

_MAX_QUEUE_LEN = 10_000


class RedisQueue:
    """Thin wrapper around Redis for event publishing and caching."""

    def __init__(self) -> None:
        self._redis = None
        self._connected = False

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    def connect(self) -> bool:
        try:
            import redis as redis_lib
            cfg = get_config().redis
            self._redis = redis_lib.Redis(
                host=cfg.host,
                port=cfg.port,
                db=cfg.db,
                password=cfg.password,
                decode_responses=True,
                socket_connect_timeout=5,
                socket_timeout=5,
            )
            self._redis.ping()
            self._connected = True
            logger.info(f"Redis connected at {cfg.host}:{cfg.port}")
            return True
        except Exception as exc:
            logger.warning(f"Redis unavailable ({exc}) — running without event queue")
            return False

    @property
    def is_connected(self) -> bool:
        return self._connected

    def get_client(self) -> Optional[Any]:
        return self._redis

    # ------------------------------------------------------------------
    # Publishing
    # ------------------------------------------------------------------

    def publish_event(self, event: Dict[str, Any]) -> None:
        if not self._connected:
            return
        try:
            cfg = get_config().redis
            payload = json.dumps({**event, "ts": time.time()})
            self._redis.lpush(cfg.event_queue_key, payload)
            self._redis.ltrim(cfg.event_queue_key, 0, _MAX_QUEUE_LEN - 1)
        except Exception as exc:
            logger.debug(f"Redis publish error: {exc}")

    # ------------------------------------------------------------------
    # Reading
    # ------------------------------------------------------------------

    def get_recent_events(self, count: int = 100) -> List[Dict[str, Any]]:
        if not self._connected:
            return []
        try:
            cfg = get_config().redis
            raw = self._redis.lrange(cfg.event_queue_key, 0, count - 1)
            return [json.loads(item) for item in raw]
        except Exception:
            return []

    def get_stats(self) -> Dict[str, Any]:
        if not self._connected:
            return {"connected": False}
        try:
            cfg = get_config().redis
            queue_len = self._redis.llen(cfg.event_queue_key)
            info = self._redis.info("server")
            return {
                "connected": True,
                "queue_length": queue_len,
                "redis_version": info.get("redis_version"),
            }
        except Exception:
            return {"connected": True, "error": "stats unavailable"}
