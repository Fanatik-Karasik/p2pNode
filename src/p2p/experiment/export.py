from __future__ import annotations

import csv
import json
from pathlib import Path

from .metrics import LookupMetrics
from .orchestrator import ExperimentResult


def _compute_stats(values: list[float]) -> dict:
    if not values:
        return {"count": 0}
    s = sorted(values)
    n = len(s)
    median = (
        s[n // 2] if n % 2 == 1
        else (s[n // 2 - 1] + s[n // 2]) / 2
    )
    p95 = s[min(int(n * 0.95), n - 1)] if n >= 20 else None
    return {
        "count": n,
        "min": round(s[0], 3),
        "max": round(s[-1], 3),
        "median": round(median, 3),
        "mean": round(sum(s) / n, 3),
        "p95": round(p95, 3) if p95 is not None else None,
    }


def compute_lookup_statistics(metrics: list[LookupMetrics]) -> dict:
    if not metrics:
        return {"count": 0}
    durations = [m.duration_ms for m in metrics]
    rpc_counts = [float(m.rpc_count) for m in metrics]
    iterations = [float(m.iterations) for m in metrics]
    successes = sum(1 for m in metrics if m.found)
    absent_before = sum(1 for m in metrics if m.target_absent_before)
    with_intermediate = sum(
        1 for m in metrics
        if m.target_absent_before and len(m.contacted_nodes) >= 1
    )
    return {
        "count": len(metrics),
        "success_rate": round(successes / len(metrics), 4),
        "target_absent_rate": round(absent_before / len(metrics), 4),
        "with_intermediate_rate": (
            round(with_intermediate / absent_before, 4)
            if absent_before else None
        ),
        "duration_ms": _compute_stats(durations),
        "rpc_count": _compute_stats(rpc_counts),
        "iterations": _compute_stats(iterations),
    }


def export_result(
    result: ExperimentResult, output_dir: Path,
) -> dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}

    # 1. Полный результат
    result_path = output_dir / "result.json"
    result_path.write_text(
        json.dumps(result.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    paths["result"] = result_path

    # 2. Lookups.csv — всегда, даже если нет наблюдений
    lookups_path = output_dir / "lookups.csv"
    with lookups_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "lookup_id", "initiator", "target",
            "target_absent_before", "rpc_count", "iterations",
            "timeouts", "errors", "found", "duration_ms",
            "contacted_nodes",
        ])
        if result.snapshot and result.snapshot.lookup_metrics:
            for m in result.snapshot.lookup_metrics:
                w.writerow([
                    m.lookup_id,
                    m.initiator_node_id.hex(),
                    m.target_node_id.hex(),
                    int(m.target_absent_before),
                    m.rpc_count,
                    m.iterations,
                    m.timeouts,
                    m.errors,
                    int(m.found),
                    round(m.duration_ms, 3),
                    ";".join(n.hex() for n in m.contacted_nodes),
                ])
    paths["lookups"] = lookups_path

    # 3. Convergence.csv — всегда
    conv_path = output_dir / "convergence.csv"
    with conv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "round_index", "total_lookups", "successful_lookups",
            "success_rate", "total_contacts_in_tables", "timestamp",
        ])
        for r in result.convergence_rounds:
            w.writerow([
                r.round_index,
                r.total_lookups,
                r.successful_lookups,
                round(r.success_rate, 4),
                r.total_contacts_in_tables,
                round(r.timestamp, 3),
            ])
    paths["convergence"] = conv_path

    # 4. Summary.json — только сводка (для записки)
    summary_path = output_dir / "summary.json"
    summary = result.summary()
    if result.snapshot:
        summary["lookup_statistics"] = compute_lookup_statistics(
            result.snapshot.lookup_metrics,
        )
    summary_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    paths["summary"] = summary_path

    return paths