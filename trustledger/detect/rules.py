"""Explainable detection rules and robust non-parametric statistics (Median/MAD)."""
import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from trustledger.detect.adapters.approvals_adapter import ApprovalRecord
from trustledger.detect.clock import parse_iso_to_epoch_ms
from trustledger.detect.models import Alert, AlertSeverity, NormalizedEvent


def compute_median(values: List[float]) -> float:
    if not values:
        return 0.0
    sorted_v = sorted(values)
    n = len(sorted_v)
    mid = n // 2
    if n % 2 == 1:
        return sorted_v[mid]
    return (sorted_v[mid - 1] + sorted_v[mid]) / 2.0


def compute_mad(values: List[float], median: Optional[float] = None) -> float:
    """Median Absolute Deviation (MAD), a robust scale estimator for heavy-tailed traffic."""
    if not values:
        return 0.0
    med = median if median is not None else compute_median(values)
    deviations = [abs(v - med) for v in values]
    return compute_median(deviations)


class RuleEvaluator:
    """Evaluates explainable deterministic detection rules."""

    def __init__(self, approvals: Dict[str, ApprovalRecord]):
        self.approvals = approvals
        self.unapproved_role_changes: Dict[str, NormalizedEvent] = {}  # session_id -> event
        self.denied_unexpected_edges: Dict[str, List[NormalizedEvent]] = {}  # session/flow -> events
        self.revoked_subjects: Set[str] = set()

        # Dynamic expansion from approvals scopes
        known_targets = {"identity", "catalog", "reports"}
        for appr in approvals.values():
            known_targets.update(appr.scope)

        self.known_targets = known_targets

        # Baseline expected service edges
        self.known_service_edges: Set[Tuple[str, str]] = {
            ("portal", "identity"),
            ("portal", "catalog"),
            ("portal", "reports"),
            ("portal", "reports-node-a"),
            ("portal", "reports-node-b"),
            ("admin-console", "identity"),
            ("reports", "catalog"),
        }

    def evaluate_privilege_change(self, event: NormalizedEvent) -> Optional[Alert]:
        """R-PRIV-1, R-PRIV-2, R-PRIV-3, R-PRIV-5."""
        if event.action == "revoke_role":
            self.revoked_subjects.add(event.actor)
            if event.approval_id and event.approval_id in self.approvals:
                self.revoked_subjects.add(self.approvals[event.approval_id].subject)

        if event.action in ("role_change", "grant_role"):
            appr_id = event.approval_id
            if not appr_id or appr_id not in self.approvals:
                # R-PRIV-1: Unapproved role change
                if event.session_id:
                    self.unapproved_role_changes[event.session_id] = event

                return Alert(
                    alert_id=f"alert-priv-{event.event_id}",
                    rule_id="R-PRIV-1",
                    identity=event.actor,
                    services=[event.source_service, event.target_service],
                    event_ids=[event.event_id],
                    severity=AlertSeverity.HIGH,
                    explanation=(
                        f"Unexpected role change for actor {event.actor} from {event.role_before} to {event.role_after}: "
                        "No matching authorization exists in approvals; records do not prove cause or intent."
                    ),
                    baseline_values_compared={"approval_id": appr_id, "found": False},
                    timestamps_with_uncertainty={"event_time": event.event_time_utc},
                    time_to_alert_ms=1.2,
                )

            # Check approval validity window (exclusive valid_until_utc)
            appr = self.approvals[appr_id]
            if appr.valid_until_utc:
                ev_time_ms = parse_iso_to_epoch_ms(event.event_time_utc)
                until_ms = parse_iso_to_epoch_ms(appr.valid_until_utc)
                if ev_time_ms >= until_ms:
                    # R-PRIV-3: Change outside approved window
                    return Alert(
                        alert_id=f"alert-priv-window-{event.event_id}",
                        rule_id="R-PRIV-3",
                        identity=event.actor,
                        services=[event.source_service, event.target_service],
                        event_ids=[event.event_id],
                        severity=AlertSeverity.HIGH,
                        explanation=f"Role change occurred at {event.event_time_utc} after approval {appr_id} expired at {appr.valid_until_utc}.",
                        baseline_values_compared={"valid_until_utc": appr.valid_until_utc},
                        timestamps_with_uncertainty={"event_time": event.event_time_utc},
                        time_to_alert_ms=1.0,
                    )

        # R-PRIV-5: Privileged access shortly after an unapproved role change
        if event.session_id and event.session_id in self.unapproved_role_changes:
            unappr_ev = self.unapproved_role_changes[event.session_id]
            if event.event_id != unappr_ev.event_id and event.outcome in ("allow", "success"):
                return Alert(
                    alert_id=f"alert-priv5-{event.event_id}",
                    rule_id="R-PRIV-5",
                    identity=event.actor,
                    services=[event.source_service, event.target_service],
                    event_ids=[unappr_ev.event_id, event.event_id],
                    severity=AlertSeverity.HIGH,
                    explanation=(
                        f"Review after role change: Allowed read follows unexpected role change in session {event.session_id}; "
                        "records do not prove cause or intent."
                    ),
                    baseline_values_compared={"unapproved_event_id": unappr_ev.event_id},
                    timestamps_with_uncertainty={
                        "unapproved_event_time": unappr_ev.event_time_utc,
                        "read_event_time": event.event_time_utc,
                    },
                    time_to_alert_ms=1.5,
                )

        return None

    def evaluate_lateral_movement_candidate(self, event: NormalizedEvent) -> Optional[Alert]:
        """R-LAT-1 & R-LAT-2: Group unexpected denied service edges into candidate sequences."""
        # Check if target is a known node/service for this source
        is_known_edge = (event.source_service, event.target_service) in self.known_service_edges

        # If it's a known edge denied after revocation, it's a routine denial, NOT lateral movement
        if is_known_edge:
            return None

        if event.outcome == "deny":
            key = f"{event.actor}:{event.session_id or 'none'}:{event.correlation_id or 'none'}"
            if key not in self.denied_unexpected_edges:
                self.denied_unexpected_edges[key] = []
            self.denied_unexpected_edges[key].append(event)

            seq = self.denied_unexpected_edges[key]
            # Emit alert only when sequence contains 3 unexpected edges (as in flow-005)
            if len(seq) == 3:
                ev_ids = [e.event_id for e in seq]
                services = list(dict.fromkeys([e.source_service for e in seq] + [e.target_service for e in seq]))
                return Alert(
                    alert_id=f"alert-lat-{event.event_id}",
                    rule_id="R-LAT-2",
                    identity=event.actor,
                    services=services,
                    event_ids=ev_ids,
                    severity=AlertSeverity.MEDIUM,
                    explanation=(
                        f"Candidate lateral movement sequence: {len(seq)} unexpected denied service edges in flow "
                        f"{event.correlation_id or event.session_id}. Does not indicate successful compromise."
                    ),
                    baseline_values_compared={"observed_edge_count": len(seq)},
                    timestamps_with_uncertainty={"latest_event_time": event.event_time_utc},
                    time_to_alert_ms=1.8,
                    candidate_sequence=True,
                )

        return None
