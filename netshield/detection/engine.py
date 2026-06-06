from __future__ import annotations

import logging
from typing import Optional

from .rules import RuleEngine, THREAT_NORMAL
from .model import ThreatModel
from .threat_scorer import ThreatScorer, ThreatDecision
from ..features.aggregator import FlowFeatures
from ..config import get_config

logger = logging.getLogger(__name__)


class DetectionEngine:
    def __init__(self, model_path: Optional[str] = None) -> None:
        cfg = get_config()
        self._rules = RuleEngine()
        self._model = ThreatModel(model_path or cfg.detection.model_path)
        self._scorer = ThreatScorer()
        self._model.load()

    def analyze(self, flow: FlowFeatures) -> ThreatDecision:
        rule_matches = self._rules.evaluate(flow)

        ml_threat, ml_conf = THREAT_NORMAL, 0.0
        try:
            ml_threat, ml_conf = self._model.predict(flow.to_vector())
        except Exception as exc:
            logger.debug(f"ML prediction skipped: {exc}")

        decision = self._scorer.score(flow.src_ip, rule_matches, ml_threat, ml_conf)

        if decision.action != "log":
            logger.warning(
                f"[{decision.action.upper()}] src={flow.src_ip} "
                f"threat={decision.threat_type} score={decision.threat_score:.2f} "
                f"| {decision.description}"
            )

        return decision
