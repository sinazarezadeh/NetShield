from __future__ import annotations

import logging
import time
from typing import Optional

from netshield.capture.packet_parser import ParsedPacket
from netshield.capture.sniffer import PacketSniffer
from netshield.config import Config, get_config
from netshield.detection.engine import DetectionEngine
from netshield.detection.threat_scorer import ACTION_BLOCK
from netshield.features.aggregator import FlowFeatures, TrafficAggregator
from netshield.features.extractor import FeatureExtractor
from netshield.log.logger import ThreatEventLogger, setup_logger
from netshield.mitigation.blocklist import BlocklistManager
from netshield.mitigation.iptables import IPTablesController
from netshield.queue.redis_queue import RedisQueue

logger = logging.getLogger("netshield.orchestrator")

_STATS_INTERVAL = 30  # seconds between stats log lines


class NetShieldOrchestrator:
    def __init__(self, config: Optional[Config] = None, dry_run: bool = False) -> None:
        self._cfg = config or get_config()
        self._dry_run = dry_run
        self._running = False

        setup_logger(
            level=self._cfg.logging.level,
            log_file=self._cfg.logging.file,
            json_format=self._cfg.logging.json_format,
            max_bytes=self._cfg.logging.max_bytes,
            backup_count=self._cfg.logging.backup_count,
        )

        self._extractor = FeatureExtractor()
        self._aggregator = TrafficAggregator(window_size=self._cfg.detection.window_size)
        self._detection = DetectionEngine()
        self._iptables = IPTablesController(dry_run=dry_run)
        self._redis = RedisQueue()
        self._redis.connect()
        self._blocklist = BlocklistManager(self._iptables, self._redis.get_client())
        self._threat_log = ThreatEventLogger(self._redis)
        self._sniffer = PacketSniffer(
            callback=self._on_packet,
            interface=self._cfg.network.interface,
            bpf_filter=self._cfg.network.bpf_filter,
        )
        self._stats = {
            "packets": 0,
            "flows": 0,
            "threats": 0,
            "blocked": 0,
        }
        self._last_stats_ts = time.time()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self) -> None:
        self._running = True
        if not self._dry_run:
            self._iptables.initialize()
        self._sniffer.start()
        logger.info(
            f"NetShield active | interface={self._cfg.network.interface} "
            f"window={self._cfg.detection.window_size}s "
            f"dry_run={self._dry_run}"
        )
        try:
            while self._running:
                time.sleep(1)
                self._maybe_log_stats()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self) -> None:
        logger.info("NetShield shutting down…")
        self._running = False
        self._sniffer.stop()
        for flow in self._aggregator.flush_all():
            self._process_flow(flow)
        logger.info(f"Shutdown complete. Stats: {self._stats}")

    @property
    def stats(self) -> dict:
        return dict(self._stats)

    # ------------------------------------------------------------------
    # Packet / flow pipeline
    # ------------------------------------------------------------------

    def _on_packet(self, packet: ParsedPacket) -> None:
        features = self._extractor.extract(packet)
        flow = self._aggregator.add_packet(features)
        if flow is not None:
            self._process_flow(flow)
        self._stats["packets"] += 1

    def _process_flow(self, flow: FlowFeatures) -> None:
        self._stats["flows"] += 1
        decision = self._detection.analyze(flow)

        if decision.threat_type != "normal" and decision.threat_score > 0.3:
            self._stats["threats"] += 1
            self._threat_log.log_threat(
                src_ip=decision.src_ip,
                threat_type=decision.threat_type,
                score=decision.threat_score,
                action=decision.action,
                description=decision.description,
            )

        if (
            decision.action == ACTION_BLOCK
            and self._cfg.mitigation.auto_block
            and not self._blocklist.is_blocked(decision.src_ip)
        ):
            blocked = self._blocklist.block(decision.src_ip)
            if blocked:
                self._stats["blocked"] += 1
                self._threat_log.log_block(
                    src_ip=decision.src_ip,
                    duration=self._cfg.mitigation.block_duration,
                    reason=decision.description,
                )

    # ------------------------------------------------------------------
    # Periodic stats
    # ------------------------------------------------------------------

    def _maybe_log_stats(self) -> None:
        now = time.time()
        if now - self._last_stats_ts >= _STATS_INTERVAL:
            logger.info(
                f"[STATS] packets={self._stats['packets']} "
                f"flows={self._stats['flows']} "
                f"threats={self._stats['threats']} "
                f"blocked={self._stats['blocked']}"
            )
            self._last_stats_ts = now
