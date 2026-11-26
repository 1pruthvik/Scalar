"""Explainable detection rules, directed service graph traversal, and robust Median/MAD statistics."""
from typing import Dict, List, Optional, Set, Tuple

from trustledger.detect.adapters.approvals_adapter import ApprovalRecord
from trustledger.detect.clock import parse_iso_to_epoch_ms
from trustledger.detect.models import Alert, AlertSeverity, NormalizedEvent

LATERAL_MIN_EDGES = 3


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
    """Evaluates explainable deterministic detection rules, service graphs, and MAD baselines."""

    def __init__(self, approvals: Dict[str, ApprovalRecord]):
        self.approvals = approvals
        self.unapproved_role_changes: Dict[str, NormalizedEvent] = {}
        self.denied_unexpected_edges: Dict[str, List[NormalizedEvent]] = {}
        self.allowed_unexpected_edges: Dict[str, List[NormalizedEvent]] = {}
        self.revoked_subjects: Dict[str, Tuple[str, float]] = {}  # subject -> (role, effective_ms)
        self.actor_event_counts: Dict[str, int] = {}
        self._stat_alerted_actors: Set[str] = set()
        self._emitted_lateral_flows: Set[str] = set()

        self.known_targets: Set[str] = {"identity", "catalog", "reports"}
        for appr in approvals.values():
            self.known_targets.update(appr.scope)

        self.known_service_edges: Set[Tuple[str, str]] = {
            ("portal", "identity"),
            ("portal", "catalog"),
            ("portal", "reports"),
            ("portal", "reports-node-a"),
            ("portal", "reports-node-b"),
            ("admin-console", "identity"),
            ("reports", "catalog"),
        }

    def _is_in_approved_scope(self, event: NormalizedEvent) -> bool:
        """Check whether event matches an active approval grant for actor + target + window."""
        for appr in self.approvals.values():
            if appr.operation != "grant_role" or appr.subject != event.actor:
                continue
            if appr.scope and event.target_service not in appr.scope:
                continue
            if appr.valid_from_utc and appr.valid_until_utc:
                from_ms = parse_iso_to_epoch_ms(appr.valid_from_utc)
                until_ms = parse_iso_to_epoch_ms(appr.valid_until_utc)
                if from_ms <= event.corrected_time_epoch_ms < until_ms:
                    return True
        return False

    def evaluate_privilege_change(self, event: NormalizedEvent) -> Optional[Alert]:
        """R-PRIV-1, R-PRIV-2, R-PRIV-3, R-PRIV-5, and post-revocation R-CRED-1."""
        if event.action == "revoke_role":
            if event.approval_id and event.approval_id in self.approvals:
                appr = self.approvals[event.approval_id]
                eff_ms = (
                    parse_iso_to_epoch_ms(appr.effective_at_utc)
                    if appr.effective_at_utc
                    else event.corrected_time_epoch_ms
                )
                self.revoked_subjects[appr.subject] = (appr.role, eff_ms)

        if event.action in ("role_change", "grant_role"):
            appr_id = event.approval_id
            if not appr_id or appr_id not in self.approvals:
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
                    timestamps_with_uncertainty={
                        "event_time": event.event_time_utc,
                        "order_uncertain": event.order_uncertain,
                    },
                    time_to_alert_ms=None,
                )

            appr = self.approvals[appr_id]
            if appr.approved_by == appr.subject:
                return Alert(
                    alert_id=f"alert-priv2-{event.event_id}",
                    rule_id="R-PRIV-2",
                    identity=event.actor,
                    services=[event.source_service, event.target_service],
                    event_ids=[event.event_id],
                    severity=AlertSeverity.HIGH,
                    explanation=f"Self-grant detected: approver {appr.approved_by} equals subject {appr.subject}.",
                    baseline_values_compared={"approved_by": appr.approved_by, "subject": appr.subject},
                    timestamps_with_uncertainty={"event_time": event.event_time_utc},
                    time_to_alert_ms=None,
                )

            if appr.subject != event.actor or (appr.role and event.role_after and appr.role != event.role_after):
                if event.session_id:
                    self.unapproved_role_changes[event.session_id] = event
                return Alert(
                    alert_id=f"alert-priv-mismatch-{event.event_id}",
                    rule_id="R-PRIV-1",
                    identity=event.actor,
                    services=[event.source_service, event.target_service],
                    event_ids=[event.event_id],
                    severity=AlertSeverity.HIGH,
                    explanation=(
                        f"Role change for {event.actor} -> {event.role_after} does not match approval {appr_id} "
                        f"(subject={appr.subject}, role={appr.role}); missing authorization."
                    ),
                    baseline_values_compared={"approval_subject": appr.subject, "approval_role": appr.role},
                    timestamps_with_uncertainty={"event_time": event.event_time_utc},
                    time_to_alert_ms=None,
                )

            ev_time_ms = event.corrected_time_epoch_ms
            if appr.valid_from_utc:
                from_ms = parse_iso_to_epoch_ms(appr.valid_from_utc)
                if ev_time_ms < from_ms:
                    return Alert(
                        alert_id=f"alert-priv-early-{event.event_id}",
                        rule_id="R-PRIV-3",
                        identity=event.actor,
                        services=[event.source_service, event.target_service],
                        event_ids=[event.event_id],
                        severity=AlertSeverity.HIGH,
                        explanation=f"Role change occurred at {event.event_time_utc} before approval {appr_id} valid_from {appr.valid_from_utc}.",
                        baseline_values_compared={"valid_from_utc": appr.valid_from_utc},
                        timestamps_with_uncertainty={"event_time": event.event_time_utc},
                        time_to_alert_ms=None,
                    )

            if appr.valid_until_utc:
                until_ms = parse_iso_to_epoch_ms(appr.valid_until_utc)
                if ev_time_ms >= until_ms:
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
                        time_to_alert_ms=None,
                    )

        # R-CRED-1: Allowed access after role revocation effective time
        if event.actor in self.revoked_subjects and event.outcome in ("allow", "success"):
            rev_role, eff_ms = self.revoked_subjects[event.actor]
            if event.corrected_time_epoch_ms >= eff_ms and event.role_before == rev_role:
                return Alert(
                    alert_id=f"alert-cred1-{event.event_id}",
                    rule_id="R-CRED-1",
                    identity=event.actor,
                    services=[event.source_service, event.target_service],
                    event_ids=[event.event_id],
                    severity=AlertSeverity.HIGH,
                    explanation=f"Allowed access observed for {event.actor} with revoked role {rev_role} after effective time.",
                    baseline_values_compared={"revoked_role": rev_role, "effective_ms": eff_ms},
                    timestamps_with_uncertainty={"event_time": event.event_time_utc},
                    time_to_alert_ms=None,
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
                    time_to_alert_ms=None,
                )

        return None

    def evaluate_lateral_movement_candidate(self, event: NormalizedEvent) -> Optional[Alert]:
        """R-LAT-1 & R-LAT-2: Directed service-graph edge & multi-hop sequence detection."""
        edge = (event.source_service, event.target_service)
        if edge in self.known_service_edges or self._is_in_approved_scope(event):
            return None

        key = f"{event.actor}:{event.session_id or 'none'}:{event.correlation_id or 'none'}"

        if event.outcome == "deny":
            seq = self.denied_unexpected_edges.setdefault(key, [])
            seq.append(event)
            if len(seq) == LATERAL_MIN_EDGES and key not in self._emitted_lateral_flows:
                self._emitted_lateral_flows.add(key)
                ev_ids = [e.event_id for e in seq]
                services = list(dict.fromkeys([s for e in seq for s in (e.source_service, e.target_service)]))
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
                    baseline_values_compared={"observed_edge_count": len(seq), "threshold": LATERAL_MIN_EDGES},
                    timestamps_with_uncertainty={"latest_event_time": event.event_time_utc},
                    candidate_sequence=True,
                )

        elif event.outcome in ("allow", "success"):
            seq_allow = self.allowed_unexpected_edges.setdefault(key, [])
            seq_allow.append(event)
            ev_ids = [e.event_id for e in seq_allow]
            services = list(dict.fromkeys([s for e in seq_allow for s in (e.source_service, e.target_service)]))
            return Alert(
                alert_id=f"alert-lat1-{event.event_id}",
                rule_id="R-LAT-1",
                identity=event.actor,
                services=services,
                event_ids=ev_ids,
                severity=AlertSeverity.HIGH,
                explanation=(
                    f"Unexpected allowed service edge {event.source_service}->{event.target_service} "
                    "outside baseline policy graph; records do not prove cause or intent."
                ),
                baseline_values_compared={"edge": f"{event.source_service}->{event.target_service}", "in_baseline": False},
                timestamps_with_uncertainty={"event_time": event.event_time_utc},
                time_to_alert_ms=None,
                candidate_sequence=len(seq_allow) >= 2,
            )

        return None

    def evaluate_volume_mad_anomaly(self, event: NormalizedEvent) -> Optional[Alert]:
        """R-STAT-1: Non-parametric Median + MAD burst detector (no ML)."""
        count = self.actor_event_counts.get(event.actor, 0) + 1
        self.actor_event_counts[event.actor] = count

        if len(self.actor_event_counts) < 5 or event.actor in self._stat_alerted_actors:
            return None

        counts = [float(c) for c in self.actor_event_counts.values()]
        med = compute_median(counts)
        mad = compute_mad(counts, med)
        threshold = max(med + 4.0 * max(mad, 1.0), 15.0)

        if float(count) > threshold:
            self._stat_alerted_actors.add(event.actor)
            return Alert(
                alert_id=f"alert-stat-{event.event_id}",
                rule_id="R-STAT-1",
                identity=event.actor,
                services=[event.source_service, event.target_service],
                event_ids=[event.event_id],
                severity=AlertSeverity.MEDIUM,
                explanation=(
                    f"Activity burst for {event.actor}: {count} events exceeds robust MAD threshold "
                    f"{threshold:.1f} (median={med:.1f}, MAD={mad:.1f}); records do not prove cause or intent."
                ),
                baseline_values_compared={
                    "median": med,
                    "mad": mad,
                    "threshold": threshold,
                    "observed": count,
                },
                timestamps_with_uncertainty={"event_time": event.event_time_utc},
                time_to_alert_ms=None,
            )
        return None
