#!/usr/bin/env python3

from __future__ import annotations

import argparse
import csv
import json
import statistics
from pathlib import Path

import matplotlib
matplotlib.use("Agg")  # headless
import matplotlib.pyplot as plt

def _boxplot(ax, data, labels):
    """matplotlib 3.9+ использует 'tick_labels', 4.0+ удалил 'labels'."""
    try:
        ax.boxplot(data, tick_labels=labels)
    except TypeError:
        ax.boxplot(data, labels=labels)

def _load_all_schemes(exp_root: Path) -> dict:
    p = exp_root / "all_schemes_summary.json"
    if not p.exists():
        raise SystemExit(f"missing {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def _load_lookups(exp_root: Path, scheme: str) -> list[dict]:
    """Все строки lookups.csv по всем прогонам одной схемы."""
    rows: list[dict] = []
    scheme_dir = exp_root / scheme
    for run_dir in sorted(scheme_dir.glob("run_*")):
        csv_path = run_dir / "lookups.csv"
        if not csv_path.exists():
            continue
        with csv_path.open(encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                row["scheme"] = scheme
                rows.append(row)
    return rows


def _percentile(values: list[float], p: float) -> float | None:
    """p95 допустим только при n>=20 (ТЗ 15.3)."""
    if len(values) < 20:
        return None
    s = sorted(values)
    idx = int(round((len(s) - 1) * p))
    return s[idx]


def build_aggregate_table(
    summaries: dict, lookups: dict[str, list[dict]],
) -> list[dict]:
    rows: list[dict] = []
    for scheme, runs in summaries.items():
        if not runs:
            continue
        n = runs[0]["n"]
        k = runs[0]["k"]

        pct_below = [r["nondegenerate"]["pct_below_n_minus_1"]
                     for r in runs]
        lookup_success = [r["nondegenerate"]["lookup_success_rate"]
                          for r in runs]
        conv_time = [r["convergence_time_sec"] for r in runs]
        converged = sum(1 for r in runs if r["converged"])
        bootstrap_offline = sum(
            1 for r in runs if r["bootstrap_offline_ok"]
        )

        holder_ok = sum(
            1 for r in runs
            if r.get("holder_failure", {})
            and r["holder_failure"].get("find_value_success")
        )
        holder_times = [
            r["holder_failure"]["duration_ms"]
            for r in runs
            if r.get("holder_failure", {})
            and r["holder_failure"].get("duration_ms") is not None
        ]

        relay_ok = sum(
            1 for r in runs
            if r.get("relay_failure", {})
            and r["relay_failure"].get("recovery_success")
        )
        relay_times = [
            r["relay_failure"]["recovery_duration_ms"]
            for r in runs
            if r.get("relay_failure", {})
            and r["relay_failure"].get("recovery_duration_ms") is not None
        ]

        scheme_lookups = lookups.get(scheme, [])
        durations = [float(r["duration_ms"]) for r in scheme_lookups]
        rpc = [float(r["rpc_count"]) for r in scheme_lookups]
        iters = [float(r["iterations"]) for r in scheme_lookups]

        rows.append({
            "scheme": scheme,
            "n": n,
            "k": k,
            "runs": len(runs),
            "converged": f"{converged}/{len(runs)}",
            "conv_time_mean": round(statistics.mean(conv_time), 3),
            "conv_time_median": round(statistics.median(conv_time), 3),
            "pct_below_mean": round(
                statistics.mean(pct_below) * 100, 1,
            ),
            "lookup_success_mean": round(
                statistics.mean(lookup_success) * 100, 1,
            ),
            "bootstrap_offline": f"{bootstrap_offline}/{len(runs)}",
            "holder_ok": f"{holder_ok}/{len(runs)}",
            "holder_time_median_ms": (
                round(statistics.median(holder_times), 1)
                if holder_times else None
            ),
            "relay_ok": f"{relay_ok}/{len(runs)}",
            "relay_time_median_ms": (
                round(statistics.median(relay_times), 1)
                if relay_times else None
            ),
            "lookup_count": len(scheme_lookups),
            "lookup_duration_median_ms": (
                round(statistics.median(durations), 1)
                if durations else None
            ),
            "lookup_duration_p95_ms": _percentile(durations, 0.95),
            "rpc_mean": (
                round(statistics.mean(rpc), 2) if rpc else None
            ),
            "iter_mean": (
                round(statistics.mean(iters), 2) if iters else None
            ),
        })
    return rows


def _plot_convergence(summaries: dict, out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(9, 5))
    for scheme, runs in summaries.items():
        if not runs:
            continue
        values = [r["convergence_time_sec"] for r in runs]
        ax.plot(
            range(1, len(values) + 1), values,
            marker="o", label=scheme,
        )
    ax.set_xlabel("Номер прогона")
    ax.set_ylabel("Время сходимости, с")
    ax.set_title("Время до операционной сходимости по схемам bootstrap")
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def _plot_lookup_duration_box(
    lookups: dict[str, list[dict]], out_path: Path,
) -> None:
    fig, ax = plt.subplots(figsize=(8, 5))
    data = []
    labels = []
    for scheme, rows in lookups.items():
        if not rows:
            continue
        data.append([float(r["duration_ms"]) for r in rows])
        labels.append(f"{scheme}\n(n={len(rows)})")
    if not data:
        plt.close(fig)
        return
    _boxplot(ax, data, labels)
    ax.set_ylabel("Длительность lookup, мс")
    ax.set_title("Распределение длительности DHT-lookup")
    ax.grid(True, alpha=0.3, axis="y")
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def _plot_rpc_count(lookups: dict[str, list[dict]], out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(8, 5))
    labels = []
    means = []
    for scheme, rows in lookups.items():
        if not rows:
            continue
        values = [float(r["rpc_count"]) for r in rows]
        labels.append(scheme)
        means.append(statistics.mean(values))
    if not labels:
        plt.close(fig)
        return
    bars = ax.bar(labels, means)
    for b, v in zip(bars, means):
        ax.text(
            b.get_x() + b.get_width() / 2, b.get_height(),
            f"{v:.2f}", ha="center", va="bottom",
        )
    ax.set_ylabel("Среднее число RPC на lookup")
    ax.set_title("Стоимость lookup в RPC по схемам bootstrap")
    ax.grid(True, alpha=0.3, axis="y")
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def _plot_recovery(
    summaries: dict, out_path: Path,
) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.5))
    holder_data, holder_labels = [], []
    relay_data, relay_labels = [], []
    for scheme, runs in summaries.items():
        if not runs:
            continue
        h = [r["holder_failure"]["duration_ms"]
             for r in runs
             if r.get("holder_failure")
             and r["holder_failure"].get("duration_ms") is not None]
        if h:
            holder_data.append(h)
            holder_labels.append(scheme)
        rr = [r["relay_failure"]["recovery_duration_ms"]
              for r in runs
              if r.get("relay_failure")
              and r["relay_failure"].get("recovery_duration_ms") is not None]
        if rr:
            relay_data.append(rr)
            relay_labels.append(scheme)

    if holder_data:
        _boxplot(ax1, holder_data, holder_labels)
    ax1.set_ylabel("мс")
    ax1.set_title("FIND_VALUE после отказа хранителя")
    ax1.grid(True, alpha=0.3, axis="y")

    if relay_data:
        _boxplot(ax2, relay_data, relay_labels)
    ax2.set_ylabel("мс")
    ax2.set_title("Восстановление после отказа релея")
    ax2.grid(True, alpha=0.3, axis="y")

    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def write_markdown_table(rows: list[dict], out_path: Path) -> None:
    headers = [
        "Схема", "Прогонов", "Сходимость",
        "Время сход., с (median)",
        "< N-1, %", "Lookup success, %",
        "Bootstrap offline",
        "Holder ok", "Holder, мс (median)",
        "Relay ok", "Relay, мс (median)",
        "Lookup мс (median)", "Lookup мс (p95)",
        "RPC mean", "Iter mean",
    ]
    lines = ["| " + " | ".join(headers) + " |"]
    lines.append("|" + "|".join(["---"] * len(headers)) + "|")
    for r in rows:
        lines.append("| " + " | ".join([
            r["scheme"],
            str(r["runs"]),
            str(r["converged"]),
            f"{r['conv_time_median']:.2f}",
            f"{r['pct_below_mean']:.1f}",
            f"{r['lookup_success_mean']:.1f}",
            r["bootstrap_offline"],
            r["holder_ok"],
            f"{r['holder_time_median_ms']:.1f}"
            if r["holder_time_median_ms"] is not None else "—",
            r["relay_ok"],
            f"{r['relay_time_median_ms']:.1f}"
            if r["relay_time_median_ms"] is not None else "—",
            f"{r['lookup_duration_median_ms']:.1f}"
            if r["lookup_duration_median_ms"] is not None else "—",
            f"{r['lookup_duration_p95_ms']:.1f}"
            if r["lookup_duration_p95_ms"] is not None else "—",
            f"{r['rpc_mean']:.2f}"
            if r["rpc_mean"] is not None else "—",
            f"{r['iter_mean']:.2f}"
            if r["iter_mean"] is not None else "—",
        ]) + " |")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--input", default="./experiment_output",
        help="каталог с all_schemes_summary.json",
    )
    parser.add_argument(
        "--output", default="./experiment_output/report",
    )
    args = parser.parse_args()

    exp_root = Path(args.input).resolve()
    out_root = Path(args.output).resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    summaries = _load_all_schemes(exp_root)
    lookups: dict[str, list[dict]] = {}
    for scheme in summaries:
        lookups[scheme] = _load_lookups(exp_root, scheme)

    table = build_aggregate_table(summaries, lookups)

    table_json = out_root / "aggregate_table.json"
    table_json.write_text(
        json.dumps(table, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    md = out_root / "aggregate_table.md"
    write_markdown_table(table, md)

    _plot_convergence(summaries, out_root / "convergence.png")
    _plot_lookup_duration_box(lookups, out_root / "lookup_duration.png")
    _plot_rpc_count(lookups, out_root / "lookup_rpc.png")
    _plot_recovery(summaries, out_root / "recovery.png")

    print("Report generated:")
    for p in sorted(out_root.iterdir()):
        print(f"  {p.name}")


if __name__ == "__main__":
    main()