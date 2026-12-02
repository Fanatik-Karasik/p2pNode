#!/usr/bin/env python3

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from p2p.experiment.bootstrap import BootstrapScheme
from p2p.experiment.export import export_result
from p2p.experiment.orchestrator import ExperimentConfig, Orchestrator


async def run_one(
    args, run_idx: int, output_root: Path,
) -> dict:
    print(f"\n{'=' * 72}")
    print(f"Run {run_idx + 1}/{args.runs} — scheme={args.scheme}, "
          f"N={args.n}, k={args.k}")
    print(f"{'=' * 72}\n")

    config = ExperimentConfig(
        n=args.n,
        k=args.k,
        alpha=args.alpha,
        replication_factor=args.r,
        bootstrap_scheme=BootstrapScheme(args.scheme),
        seed=args.seed + run_idx,
        num_control_lookups=args.lookups,
    )

    with tempfile.TemporaryDirectory() as td:
        orch = Orchestrator(config, Path(td))
        if args.skip_failures:
            orch.SKIP_FAILURES = True
        t0 = time.monotonic()
        result = await orch.run()
        elapsed = time.monotonic() - t0

    run_dir = output_root / f"run_{run_idx:02d}"
    paths = export_result(result, run_dir)
    print(f"\nРезультаты сохранены в {run_dir}:")
    for name, p in paths.items():
        print(f"  {name:12s} -> {p.name}")

    summary = result.summary()
    print(f"\nСводка:")
    print(f"  Длительность прогона: {elapsed:.2f} s")
    print(f"  Сходимость: {result.convergence_reached} "
          f"({result.time_to_convergence_sec:.2f} s)")
    nd = summary.get("nondegenerate", {})
    print(f"  Невырожденность DHT: "
          f"{nd.get('criteria_80pct_below_n_minus_1', '?')} "
          f"(ниже N-1: {nd.get('pct_below_n_minus_1', 0) * 100:.1f}%)")
    print(f"  Lookup успешных: "
          f"{nd.get('lookup_success_rate', 0) * 100:.1f}%")
    print(f"  Bootstrap-offline lookup: "
          f"{result.bootstrap_offline_lookups_success}")
    if result.holder_failure:
        hf = result.holder_failure
        print(f"  Отказ хранителя: "
              f"{'OK' if hf.find_value_success else 'FAIL'} "
              f"({hf.duration_ms:.1f} ms)")
    if result.relay_failure:
        rf = result.relay_failure
        print(f"  Отказ релея: "
              f"{'recovered' if rf.recovery_success else 'FAIL'} "
              f"({rf.recovery_duration_ms:.1f} ms, "
              f"delivery={rf.delivery_verified})")

    return {"run_index": run_idx, **summary}


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--n", type=int, default=12)
    parser.add_argument("--k", type=int, default=3)
    parser.add_argument("--alpha", type=int, default=3)
    parser.add_argument("--r", type=int, default=3,
                        help="replication_factor")
    parser.add_argument(
        "--scheme", choices=[s.value for s in BootstrapScheme],
        default="star",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--lookups", type=int, default=30)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--output", default="./experiment_output")
    parser.add_argument("--skip-failures", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )

    output_root = Path(args.output).resolve()
    output_root.mkdir(parents=True, exist_ok=True)

    print(f"Конфигурация: N={args.n}, k={args.k}, alpha={args.alpha}, "
          f"R={args.r}, scheme={args.scheme}, "
          f"lookups={args.lookups}, runs={args.runs}")
    print(f"Output: {output_root}")

    summaries: list[dict] = []
    try:
        for run_idx in range(args.runs):
            s = await run_one(args, run_idx, output_root)
            summaries.append(s)
    finally:
        all_runs_path = output_root / "all_runs_summary.json"
        all_runs_path.write_text(
            json.dumps(summaries, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"\nИтоговая сводка по {len(summaries)} прогонам: "
              f"{all_runs_path}")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nПрервано пользователем")