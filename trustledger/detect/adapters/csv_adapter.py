"""Adapter for parsing event logs from CSV or JSONL into NormalizedEvents."""
import csv
import json
from pathlib import Path
from typing import Any

from trustledger.detect.clock import ClockAligner
from trustledger.detect.models import NormalizedEvent


class EventAdapter:
    """Parses events CSV or JSONL files into strictly validated NormalizedEvents."""

    def __init__(self, clock_aligner: ClockAligner | None = None):
        self.aligner = clock_aligner or ClockAligner()

    def load_events(self, file_path: Path) -> list[NormalizedEvent]:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Event file not found: {path}")

        if path.suffix == ".csv":
            return self._load_csv(path)
        return self._load_jsonl(path)

    def _load_csv(self, path: Path) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        with open(path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for idx, row in enumerate(reader):
                ev = self._parse_dict(row, idx)
                events.append(ev)
        return events

    def _load_jsonl(self, path: Path) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        with open(path, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f):
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                events.append(self._parse_dict(row, idx))
        return events

    def _parse_dict(self, row: dict[str, Any], idx: int) -> NormalizedEvent:
        event_time = row["event_time_utc"]
        recv_time = row["received_time_utc"]
        offset_ms = int(row.get("source_clock_offset_ms", 0) or 0)

        corrected_ms, delay_ms, uncertainty_ms, out_of_range = self.aligner.align(
            event_time, recv_time, offset_ms
        )

        return NormalizedEvent(
            event_id=str(row["event_id"]),
            event_time_utc=event_time,
            received_time_utc=recv_time,
            source_clock_offset_ms=offset_ms,
            corrected_time_epoch_ms=corrected_ms,
            actor=str(row["actor"]),
            source_service=str(row["source_service"]),
            target_service=str(row["target_service"]),
            action=str(row["action"]),
            role_before=str(row.get("role_before", "")),
            role_after=str(row.get("role_after", "")),
            outcome=str(row["outcome"]),
            approval_id=str(row["approval_id"]) if row.get("approval_id") else None,
            session_id=str(row["session_id"]) if row.get("session_id") else None,
            correlation_id=str(row["correlation_id"]) if row.get("correlation_id") else None,
            receipt_index=idx,
            order_uncertain=False,
            offset_out_of_range=out_of_range,
            uncertainty_ms=uncertainty_ms,
        )
