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


async def run_scheme(
    scheme: BootstrapScheme, args, output_root: Path,
) -> list[dict]:
    summaries: list[dict] = []
    scheme_dir = output_root / scheme.value
    scheme_dir.mkdir(parents=True, exist_ok=True)

    for run_idx in range(args.runs):
        print(f"\n{'=' * 72}")
        print(f"[{scheme.value}] Run {run_idx + 1}/{args.runs} — "
              f"N={args.n}, k={args.k}")
        print(f"{'=' * 72}\n")

        config = ExperimentConfig(
            n=args.n,
            k=args.k,
            alpha=args.alpha,
            replication_factor=args.r,
            bootstrap_scheme=scheme,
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

        run_dir = scheme_dir / f"run_{run_idx:02d}"
        export_result(result, run_dir)

        summary = result.summary()
        summary["run_index"] = run_idx
        summary["wall_time_sec"] = round(elapsed, 3)
        summaries.append(summary)

        nd = summary.get("nondegenerate", {})
        print(f"  Wall time: {elapsed:.2f} s")
        print(f"  Converged: {result.convergence_reached} "
              f"({result.time_to_convergence_sec:.2f} s)")
        print(f"  pct_below_n_minus_1: "
              f"{nd.get('pct_below_n_minus_1', 0) * 100:.1f}%")
        print(f"  Lookup success: "
              f"{nd.get('lookup_success_rate', 0) * 100:.1f}%")
        print(f"  Absent-before lookups: "
              f"{nd.get('absent_before_lookups', 0)}")
        if result.holder_failure:
            print(f"  Holder recovery: "
                  f"{'OK' if result.holder_failure.find_value_success else 'FAIL'} "
                  f"({result.holder_failure.duration_ms:.1f} ms)")
        if result.relay_failure:
            rf = result.relay_failure
            print(f"  Relay recovery: "
                  f"{'OK' if rf.recovery_success else 'FAIL'} "
                  f"({rf.recovery_duration_ms:.1f} ms)")

    path = scheme_dir / "scheme_summary.json"
    path.write_text(
        json.dumps(summaries, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"\n  Scheme summary: {path}")
    return summaries


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=12)
    parser.add_argument("--k", type=int, default=3)
    parser.add_argument("--alpha", type=int, default=3)
    parser.add_argument("--r", type=int, default=3)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--lookups", type=int, default=30)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument(
        "--schemes", nargs="+",
        default=["star", "ring", "tree", "multi_seed"],
    )
    parser.add_argument("--output", default="./experiment_output")
    parser.add_argument("--skip-failures", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.WARNING if not args.verbose else logging.DEBUG,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )

    output_root = Path(args.output).resolve()
    output_root.mkdir(parents=True, exist_ok=True)

    print(f"Config: N={args.n}, k={args.k}, alpha={args.alpha}, "
          f"R={args.r}, lookups={args.lookups}, runs={args.runs}")
    print(f"Schemes: {args.schemes}")
    print(f"Output: {output_root}")

    all_summaries: dict[str, list[dict]] = {}
    for scheme_name in args.schemes:
        scheme = BootstrapScheme(scheme_name)
        all_summaries[scheme.value] = await run_scheme(
            scheme, args, output_root,
        )

    manifest_path = output_root / "all_schemes_summary.json"
    manifest_path.write_text(
        json.dumps(all_summaries, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"\n{'=' * 72}")
    print(f"Manifest: {manifest_path}")
    print(f"{'=' * 72}")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nInterrupted")