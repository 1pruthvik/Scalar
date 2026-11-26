"""Evaluation harness measuring Precision, Recall, F1, false alert rate, median time to alert, and throughput."""
import json
import os
import platform
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

from eval.generate import SyntheticLogGenerator
from trustledger.detect.engine import DetectionPipeline


def run_evaluation(num_seeds: int = 10, out_path: Path | None = None) -> dict[str, Any]:
    precisions: list[float] = []
    recalls: list[float] = []
    f1s: list[float] = []
    far_list: list[float] = []
    throughputs: list[float] = []
    alert_latencies_ms: list[float] = []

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

            t0 = time.monotonic()
            pipeline = DetectionPipeline(approvals_file)
            alerts = pipeline.run_file(events_file)
            duration = time.monotonic() - t0

            throughputs.append(len(events_raw) / duration if duration > 0 else 0.0)
            for a in alerts:
                if a.time_to_alert_ms is not None:
                    alert_latencies_ms.append(a.time_to_alert_ms)

            alerted_event_ids = set()
            for a in alerts:
                alerted_event_ids.update(a.event_ids)

            tp = sum(1 for eid in alerted_event_ids if labels.get(eid) != "benign")
            fp = sum(1 for eid in alerted_event_ids if labels.get(eid) == "benign")
            fn = sum(1 for eid, lbl in labels.items() if lbl != "benign" and eid not in alerted_event_ids)

            prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
            rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
            num_benign = sum(1 for lbl in labels.values() if lbl == "benign")
            far = fp / (num_benign / 1000.0) if num_benign > 0 else 0.0

            precisions.append(prec)
            recalls.append(rec)
            f1s.append(f1)
            far_list.append(far)

    result: dict[str, Any] = {
        "num_seeds": num_seeds,
        "mean_precision": round(statistics.mean(precisions), 4),
        "mean_recall": round(statistics.mean(recalls), 4),
        "mean_f1": round(statistics.mean(f1s), 4),
        "mean_false_alerts_per_1000": round(statistics.mean(far_list), 4),
        "median_time_to_alert_ms": round(statistics.median(alert_latencies_ms), 4) if alert_latencies_ms else "not_measured",
        "mean_events_per_sec": round(statistics.mean(throughputs), 2),
        "python_version": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}",
        "cpu_count": os.cpu_count(),
    }

    target = out_path or (Path(__file__).resolve().parent.parent / "build" / "eval-metrics.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


if __name__ == "__main__":
    results = run_evaluation(10)
    print(json.dumps(results, indent=2))
