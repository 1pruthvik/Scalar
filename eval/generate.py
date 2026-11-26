"""Synthetic labelled log generator covering benign admin, lateral movement, skew, and bursts."""
import datetime
import random
from typing import Any, Dict, List, Tuple


class SyntheticLogGenerator:
    """Generates realistic synthetic event streams with ground-truth labels for evaluation."""

    def __init__(self, seed: int = 42):
        self.rng = random.Random(seed)  # nosec B311 - seeded synthetic test data generator

    def generate_workload(
        self,
        num_benign: int = 1000,
        num_attacks: int = 60,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, str]]:
        """Generate events, approvals, and ground-truth labels."""
        events: List[Dict[str, Any]] = []
        labels: Dict[str, str] = {}
        approvals_list: List[Dict[str, Any]] = []

        base_time = datetime.datetime(2026, 3, 1, 9, 0, 0, tzinfo=datetime.timezone.utc)
        curr_time = base_time

        for i in range(10):
            appr_id = f"appr-{i:03d}"
            approvals_list.append({
                "approval_id": appr_id,
                "approved_by": "user-admin",
                "subject": f"user-worker-{i}",
                "operation": "grant_role",
                "role": "report-reader",
                "scope": ["reports", "catalog"],
                "valid_from_utc": (curr_time + datetime.timedelta(minutes=i * 10)).isoformat(),
                "valid_until_utc": (curr_time + datetime.timedelta(minutes=i * 10 + 30)).isoformat(),
            })

        approvals_doc = {"synthetic": True, "changes": approvals_list}
        ev_counter = 0

        # Benign baseline events (uniformly spread across 40 users so no benign actor hits burst anomaly)
        for _ in range(num_benign):
            ev_counter += 1
            ev_id = f"evt-b-{ev_counter:05d}"
            curr_time += datetime.timedelta(milliseconds=self.rng.randint(50, 500))

            actor = f"user-{self.rng.randint(1, 40)}"
            offset_ms = self.rng.choice([0, 0, 0, 500, -500])
            ev_dt = curr_time + datetime.timedelta(milliseconds=offset_ms)
            events.append({
                "event_id": ev_id,
                "event_time_utc": ev_dt.isoformat(),
                "received_time_utc": (curr_time + datetime.timedelta(milliseconds=self.rng.randint(10, 50))).isoformat(),
                "source_clock_offset_ms": offset_ms,
                "actor": actor,
                "source_service": "portal",
                "target_service": self.rng.choice(["identity", "catalog"]),
                "action": "read",
                "role_before": "viewer",
                "role_after": "viewer",
                "outcome": "allow",
                "approval_id": "",
                "session_id": f"sess-{actor}",
                "correlation_id": f"flow-{self.rng.randint(1, 100)}",
            })
            labels[ev_id] = "benign"

        # Attack scenarios: unapproved role escalation + follow-on read, 3-hop denied lateral movement, unexpected allowed hop
        scenarios = max(1, num_attacks // 6)
        for i in range(scenarios):
            curr_time += datetime.timedelta(milliseconds=200)
            actor_priv = f"mal-user-{i}"
            sess_priv = f"sess-mal-{i}"

            # 1a. Unapproved role change
            ev_counter += 1
            eid_rc = f"evt-a-{ev_counter:05d}"
            events.append({
                "event_id": eid_rc,
                "event_time_utc": curr_time.isoformat(),
                "received_time_utc": curr_time.isoformat(),
                "source_clock_offset_ms": 0,
                "actor": actor_priv,
                "source_service": "admin-console",
                "target_service": "identity",
                "action": "role_change",
                "role_before": "viewer",
                "role_after": "operator",
                "outcome": "success",
                "approval_id": "",
                "session_id": sess_priv,
                "correlation_id": f"flow-priv-{i}",
            })
            labels[eid_rc] = "malicious_privilege_escalation"

            # 1b. Follow-on allowed read
            curr_time += datetime.timedelta(milliseconds=100)
            ev_counter += 1
            eid_rd = f"evt-a-{ev_counter:05d}"
            events.append({
                "event_id": eid_rd,
                "event_time_utc": curr_time.isoformat(),
                "received_time_utc": curr_time.isoformat(),
                "source_clock_offset_ms": 0,
                "actor": actor_priv,
                "source_service": "portal",
                "target_service": "reports",
                "action": "read",
                "role_before": "operator",
                "role_after": "operator",
                "outcome": "allow",
                "approval_id": "",
                "session_id": sess_priv,
                "correlation_id": f"flow-priv-{i}",
            })
            labels[eid_rd] = "review_after_role_change"

            # 2. 3-hop denied lateral movement probe
            actor_lat = f"svc-lat-{i}"
            sess_lat = f"sess-lat-{i}"
            flow_lat = f"flow-lat-{i}"
            for src, dst in [("reports", "billing"), ("billing", "archive"), ("archive", "identity")]:
                curr_time += datetime.timedelta(milliseconds=50)
                ev_counter += 1
                eid_l = f"evt-a-{ev_counter:05d}"
                events.append({
                    "event_id": eid_l,
                    "event_time_utc": curr_time.isoformat(),
                    "received_time_utc": curr_time.isoformat(),
                    "source_clock_offset_ms": 0,
                    "actor": actor_lat,
                    "source_service": src,
                    "target_service": dst,
                    "action": "read",
                    "role_before": "service-reader",
                    "role_after": "service-reader",
                    "outcome": "deny",
                    "approval_id": "",
                    "session_id": sess_lat,
                    "correlation_id": flow_lat,
                })
                labels[eid_l] = "candidate_lateral_movement"

            # 3. Unexpected allowed service edge
            curr_time += datetime.timedelta(milliseconds=50)
            ev_counter += 1
            eid_u = f"evt-a-{ev_counter:05d}"
            events.append({
                "event_id": eid_u,
                "event_time_utc": curr_time.isoformat(),
                "received_time_utc": curr_time.isoformat(),
                "source_clock_offset_ms": 0,
                "actor": f"svc-unexp-{i}",
                "source_service": "billing",
                "target_service": "archive",
                "action": "read",
                "role_before": "service-reader",
                "role_after": "service-reader",
                "outcome": "allow",
                "approval_id": "",
                "session_id": f"sess-unexp-{i}",
                "correlation_id": f"flow-unexp-{i}",
            })
            labels[eid_u] = "unexpected_allowed_edge"

        return events, approvals_doc, labels
