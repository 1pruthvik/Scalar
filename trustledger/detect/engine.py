"""Streaming detection pipeline, timeline ordering with uncertainty flags, and active response."""
import json
import time
from pathlib import Path
from typing import List, Optional, Set

from trustledger.detect.adapters.approvals_adapter import ApprovalsAdapter
from trustledger.detect.adapters.csv_adapter import EventAdapter
from trustledger.detect.models import Alert, AlertSeverity, NormalizedEvent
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
        """Flag receipt-order inversions, sort corrected timeline, evaluate rules, and measure alert latency."""
        alerts: List[Alert] = []

        # 1. Inspect receipt order for arrival inversions without overwriting source evidence
        for i in range(len(events) - 1):
            if events[i].corrected_time_epoch_ms > events[i + 1].corrected_time_epoch_ms:
                events[i] = events[i]._replace(order_uncertain=True)

        # 2. Sort a timeline copy by corrected event time while preserving receipt_index
        timeline = sorted(events, key=lambda e: (e.corrected_time_epoch_ms, e.receipt_index))

        for event in timeline:
            t_start = time.perf_counter()

            candidates: List[Alert] = []
            p_alert = self.evaluator.evaluate_privilege_change(event)
            if p_alert:
                candidates.append(p_alert)

            lat_alert = self.evaluator.evaluate_lateral_movement_candidate(event)
            if lat_alert:
                candidates.append(lat_alert)

            stat_alert = self.evaluator.evaluate_volume_mad_anomaly(event)
            if stat_alert:
                candidates.append(stat_alert)

            elapsed_ms = max(0.001, round((time.perf_counter() - t_start) * 1000.0, 4))
            for alert in candidates:
                ts_meta = dict(alert.timestamps_with_uncertainty)
                ts_meta["uncertainty_ms"] = event.uncertainty_ms
                if event.offset_out_of_range:
                    ts_meta["source_offset_out_of_range"] = True
                updated = alert._replace(time_to_alert_ms=elapsed_ms, timestamps_with_uncertainty=ts_meta)
                if active_response and updated.severity == AlertSeverity.HIGH:
                    self.quarantine_identity(updated.identity)
                    updated = updated._replace(quarantined=True)
                alerts.append(updated)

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
            Path(output_path).write_text(
                json.dumps([a.to_dict() for a in alerts], indent=2),
                encoding="utf-8",
            )

        return alerts
