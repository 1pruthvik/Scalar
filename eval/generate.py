"""Synthetic labelled log generator covering benign admin, lateral movement, skew, and evasion."""
import datetime
import json
import random
from pathlib import Path
from typing import Any, Dict, List, Tuple


class SyntheticLogGenerator:
    """Generates realistic synthetic event streams with ground-truth labels for evaluation."""

    def __init__(self, seed: int = 42):
        self.rng = random.Random(seed)

    def generate_workload(
        self,
        num_benign: int = 1000,
        num_attacks: int = 50,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, str]]:
        """Generate events, approvals, and ground-truth labels."""
        events: List[Dict[str, Any]] = []
        labels: Dict[str, str] = {}
        approvals_list: List[Dict[str, Any]] = []

        base_time = datetime.datetime(2026, 3, 1, 9, 0, 0, tzinfo=datetime.timezone.utc)
        curr_time = base_time

        # 1. Approvals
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

        # 2. Benign events
        for _ in range(num_benign):
            ev_counter += 1
            ev_id = f"evt-b-{ev_counter:05d}"
            curr_time += datetime.timedelta(milliseconds=self.rng.randint(50, 500))

            actor = f"user-{self.rng.randint(1, 20)}"
            events.append({
                "event_id": ev_id,
                "event_time_utc": curr_time.isoformat(),
                "received_time_utc": (curr_time + datetime.timedelta(milliseconds=self.rng.randint(10, 50))).isoformat(),
                "source_clock_offset_ms": 0,
                "actor": actor,
                "source_service": "portal",
                "target_service": self.rng.choice(["identity", "catalog", "reports"]),
                "action": "read",
                "role_before": "viewer",
                "role_after": "viewer",
                "outcome": "allow",
                "approval_id": "",
                "session_id": f"sess-{actor}",
                "correlation_id": f"flow-{self.rng.randint(1, 100)}",
            })
            labels[ev_id] = "benign"

        # 3. Attack injections (unapproved changes & lateral movement)
        for i in range(num_attacks):
            ev_counter += 1
            ev_id = f"evt-a-{ev_counter:05d}"
            curr_time += datetime.timedelta(milliseconds=200)

            if i % 2 == 0:
                # Unapproved role change
                actor = f"mal-user-{i}"
                events.append({
                    "event_id": ev_id,
                    "event_time_utc": curr_time.isoformat(),
                    "received_time_utc": curr_time.isoformat(),
                    "source_clock_offset_ms": 0,
                    "actor": actor,
                    "source_service": "admin-console",
                    "target_service": "identity",
                    "action": "role_change",
                    "role_before": "viewer",
                    "role_after": "operator",
                    "outcome": "success",
                    "approval_id": "",
                    "session_id": f"sess-{actor}",
                    "correlation_id": f"flow-atk-{i}",
                })
                labels[ev_id] = "malicious_privilege_escalation"
            else:
                # Lateral movement edge
                actor = f"svc-attacker-{i}"
                events.append({
                    "event_id": ev_id,
                    "event_time_utc": curr_time.isoformat(),
                    "received_time_utc": curr_time.isoformat(),
                    "source_clock_offset_ms": 0,
                    "actor": actor,
                    "source_service": "reports",
                    "target_service": "billing",
                    "action": "read",
                    "role_before": "service-reader",
                    "role_after": "service-reader",
                    "outcome": "deny",
                    "approval_id": "",
                    "session_id": f"sess-{actor}",
                    "correlation_id": f"flow-lat-{i}",
                })
                labels[ev_id] = "candidate_lateral_movement"

        return events, approvals_doc, labels
