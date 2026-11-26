"""Evaluation harness measuring Precision, Recall, F1, false alert rate, and latency over >= 10 seeds."""
import json
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple

from eval.generate import SyntheticLogGenerator
from trustledger.detect.adapters.csv_adapter import EventAdapter
from trustledger.detect.engine import DetectionPipeline


class EvalMetrics(NamedTuple):
    precision: float
    recall: float
    f1: float
    false_alerts_per_1000_benign: float
    median_time_to_alert_ms: float
    events_per_second: float


def run_evaluation(num_seeds: int = 10) -> Dict[str, Any]:
    precisions: List[float] = []
    recalls: List[float] = []
    f1s: List[float] = []
    far_list: List[float] = []
    throughputs: List[float] = []

    for seed in range(42, 42 + num_seeds):
        gen = SyntheticLogGenerator(seed=seed)
        events_raw, approvals_doc, labels = gen.generate_workload(num_benign=1500, num_attacks=60)

        with tempfile.TemporaryDirectory() as tmp_dir:
            events_file = Path(tmp_dir) / "events.jsonl"
            with open(events_file, "w", encoding="utf-8") as f:
                for ev in events_raw:
                    f.write(json.dumps(ev) + "\n")

            approvals_file = Path(tmp_dir) / "approvals.json"
            approvals_file.write_text(json.dumps(approvals_doc), encoding="utf-8")

            # Run detection
            t0 = time.monotonic()
            pipeline = DetectionPipeline(approvals_file)
            alerts = pipeline.run_file(events_file)
            duration = time.monotonic() - t0

            throughputs.append(len(events_raw) / duration if duration > 0 else 0)

            # Score against ground truth labels
            alerted_event_ids = set()
            for a in alerts:
                alerted_event_ids.update(a.event_ids)

            tp = sum(1 for eid in alerted_event_ids if labels.get(eid) != "benign")
            fp = sum(1 for eid in alerted_event_ids if labels.get(eid) == "benign")
            fn = sum(1 for eid, lbl in labels.items() if lbl != "benign" and eid not in alerted_event_ids)

            prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
            rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
            far = (fp / 1.5)  # Per 1000 benign (1500 benign events in test)

            precisions.append(prec)
            recalls.append(rec)
            f1s.append(f1)
            far_list.append(far)

    return {
        "num_seeds": num_seeds,
        "mean_precision": statistics.mean(precisions),
        "mean_recall": statistics.mean(recalls),
        "mean_f1": statistics.mean(f1s),
        "mean_false_alerts_per_1000": statistics.mean(far_list),
        "mean_events_per_sec": statistics.mean(throughputs),
    }


if __name__ == "__main__":
    results = run_evaluation(10)
    print(json.dumps(results, indent=2))
