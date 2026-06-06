from __future__ import annotations

import logging
import threading
import time
from typing import Dict, Optional, Set, Tuple

from .iptables import IPTablesController
from ..config import get_config

logger = logging.getLogger(__name__)


class BlocklistManager:
    """Thread-safe IP blocklist with TTL auto-expiry and Redis persistence."""

    def __init__(
        self,
        iptables: IPTablesController,
        redis_client=None,
    ) -> None:
        self._iptables = iptables
        self._redis = redis_client
        cfg = get_config()
        self._default_duration = cfg.mitigation.block_duration
        self._whitelist: Set[str] = set(cfg.mitigation.whitelist)

        # ip -> (block_time, unblock_time)
        self._blocked: Dict[str, Tuple[float, float]] = {}
        self._lock = threading.Lock()

        self._gc = threading.Thread(target=self._gc_loop, daemon=True, name="netshield-blocklist-gc")
        self._gc.start()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def block(self, ip: str, duration: Optional[int] = None) -> bool:
        if ip in self._whitelist:
            logger.debug(f"Skipping block for whitelisted IP {ip}")
            return False

        dur = duration if duration is not None else self._default_duration
        now = time.time()

        with self._lock:
            if ip in self._blocked:
                return False
            ok = self._iptables.block_ip(ip)
            if ok:
                self._blocked[ip] = (now, now + dur)
                self._redis_set(ip, now + dur)
                logger.info(f"Blocked {ip} for {dur}s")
            return ok

    def unblock(self, ip: str) -> bool:
        with self._lock:
            if ip not in self._blocked:
                return False
            ok = self._iptables.unblock_ip(ip)
            if ok:
                del self._blocked[ip]
                self._redis_del(ip)
                logger.info(f"Unblocked {ip}")
            return ok

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            return ip in self._blocked

    def get_blocked(self) -> Dict[str, float]:
        """Returns {ip: unblock_timestamp} for all currently blocked IPs."""
        with self._lock:
            return {ip: data[1] for ip, data in self._blocked.items()}

    def add_to_whitelist(self, ip: str) -> None:
        self._whitelist.add(ip)
        if self.is_blocked(ip):
            self.unblock(ip)

    def remove_from_whitelist(self, ip: str) -> None:
        self._whitelist.discard(ip)

    # ------------------------------------------------------------------
    # Garbage collection
    # ------------------------------------------------------------------

    def _gc_loop(self) -> None:
        while True:
            time.sleep(60)
            now = time.time()
            expired = []
            with self._lock:
                for ip, (_, unblock_at) in list(self._blocked.items()):
                    if now >= unblock_at:
                        expired.append(ip)
            for ip in expired:
                logger.info(f"TTL expired — auto-unblocking {ip}")
                self.unblock(ip)

    # ------------------------------------------------------------------
    # Redis helpers
    # ------------------------------------------------------------------

    def _redis_set(self, ip: str, expire_at: float) -> None:
        if self._redis is None:
            return
        try:
            key = f"{get_config().redis.blocklist_key}:{ip}"
            ttl = max(1, int(expire_at - time.time()))
            self._redis.setex(key, ttl, str(expire_at))
        except Exception as exc:
            logger.debug(f"Redis set error: {exc}")

    def _redis_del(self, ip: str) -> None:
        if self._redis is None:
            return
        try:
            self._redis.delete(f"{get_config().redis.blocklist_key}:{ip}")
        except Exception:
            pass
