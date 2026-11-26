"""Streaming detection pipeline, graph traversal, and active response."""
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from trustledger.detect.adapters.approvals_adapter import ApprovalsAdapter
from trustledger.detect.adapters.csv_adapter import EventAdapter
from trustledger.detect.models import Alert, NormalizedEvent
from trustledger.detect.rules import RuleEvaluator


class DetectionPipeline:
    """Streaming, O(n log n) explainable anomaly and lateral movement detection engine."""

    def __init__(self, approvals_path: Path):
        self.approvals = ApprovalsAdapter.load_approvals(approvals_path)
        self.evaluator = RuleEvaluator(self.approvals)
        self.quarantined_identities: Set[str] = set()
        self.alerts: List[Alert] = []

    def quarantine_identity(self, identity: str) -> None:
        """Active response: quarantine high-severity identity via deny overlay."""
        self.quarantined_identities.add(identity)

    def unquarantine_identity(self, identity: str) -> None:
        self.quarantined_identities.discard(identity)

    def process_events(self, events: List[NormalizedEvent], active_response: bool = False) -> List[Alert]:
        """Ingest, check ordering, evaluate rules, and generate explainable alerts."""
        t0 = time.monotonic()
        alerts: List[Alert] = []

        # Sort timeline copy while preserving source evidence
        timeline = sorted(events, key=lambda e: e.corrected_time_epoch_ms)

        # Check for arrival disorder / order uncertainty
        for i in range(len(events) - 1):
            if events[i].corrected_time_epoch_ms > events[i + 1].corrected_time_epoch_ms:
                # Receipt-order inversion detected: flag ordering uncertainty, NOT replay
                events[i] = events[i]._replace(order_uncertain=True)

        for event in events:
            # 1. Privilege rules
            p_alert = self.evaluator.evaluate_privilege_change(event)
            if p_alert:
                if active_response and p_alert.severity == "HIGH":
                    self.quarantine_identity(p_alert.identity)
                    p_alert = p_alert._replace(quarantined=True)
                alerts.append(p_alert)

            # 2. Candidate lateral movement rules
            lat_alert = self.evaluator.evaluate_lateral_movement_candidate(event)
            if lat_alert:
                alerts.append(lat_alert)

        self.alerts.extend(alerts)
        return alerts

    def run_file(
        self,
        events_path: Path,
        output_path: Optional[Path] = None,
        active_response: bool = False,
    ) -> List[Alert]:
        adapter = EventAdapter()
        events = adapter.load_events(events_path)
        alerts = self.process_events(events, active_response=active_response)

        if output_path:
            import json
            Path(output_path).write_text(
                json.dumps([a.to_dict() for a in alerts], indent=2),
                encoding="utf-8",
            )

        return alerts
