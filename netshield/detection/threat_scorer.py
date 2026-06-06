from __future__ import annotations

from dataclasses import dataclass
from typing import List

from .rules import RuleMatch, THREAT_NORMAL
from ..config import get_config

ACTION_LOG = "log"
ACTION_ALERT = "alert"
ACTION_BLOCK = "block"

_BLOCK_THRESHOLD = 0.75
_ALERT_THRESHOLD = 0.40


@dataclass
class ThreatDecision:
    src_ip: str
    threat_type: str
    threat_score: float
    action: str
    rule_matches: List[RuleMatch]
    ml_threat_type: str
    ml_confidence: float
    description: str


class ThreatScorer:
    def __init__(self) -> None:
        cfg = get_config().detection
        self._ml_w = cfg.ensemble_ml_weight
        self._rule_w = cfg.ensemble_rule_weight
        self._ml_threshold = cfg.ml_threshold

    def score(
        self,
        src_ip: str,
        rule_matches: List[RuleMatch],
        ml_threat: str,
        ml_conf: float,
    ) -> ThreatDecision:
        rule_score = max((m.confidence for m in rule_matches), default=0.0)
        rule_threat = rule_matches[0].threat_type if rule_matches else THREAT_NORMAL

        # Weighted ensemble
        both_malicious = rule_threat != THREAT_NORMAL and ml_threat != THREAT_NORMAL
        if both_malicious:
            combined = self._rule_w * rule_score + self._ml_w * ml_conf
            primary = ml_threat if ml_conf > rule_score else rule_threat
        elif rule_threat != THREAT_NORMAL:
            combined = self._rule_w * rule_score
            primary = rule_threat
        elif ml_threat != THREAT_NORMAL and ml_conf >= self._ml_threshold:
            combined = self._ml_w * ml_conf
            primary = ml_threat
        else:
            combined = 0.0
            primary = THREAT_NORMAL

        if combined >= _BLOCK_THRESHOLD:
            action = ACTION_BLOCK
        elif combined >= _ALERT_THRESHOLD:
            action = ACTION_ALERT
        else:
            action = ACTION_LOG

        parts: List[str] = []
        if rule_matches:
            parts.append("Rules[" + ", ".join(m.description for m in rule_matches) + "]")
        if ml_threat != THREAT_NORMAL:
            parts.append(f"ML[{ml_threat} {ml_conf:.0%}]")

        return ThreatDecision(
            src_ip=src_ip,
            threat_type=primary,
            threat_score=combined,
            action=action,
            rule_matches=rule_matches,
            ml_threat_type=ml_threat,
            ml_confidence=ml_conf,
            description=" ".join(parts) or "Normal traffic",
        )
