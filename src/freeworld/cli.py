"""Command line entry point used by the GitHub Actions workflow."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

from .pipeline import gate_from_env, run_build


def _append_github_output(key: str, value: str) -> None:
    target = os.environ.get("GITHUB_OUTPUT")
    if not target:
        return
    with open(target, "a", encoding="utf-8") as fh:
        fh.write(f"{key}={value}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="freeworld")
    sub = parser.add_subparsers(dest="command", required=True)

    gate = sub.add_parser("gate", help="skip a build when dist/meta.json is fresh")
    gate.add_argument("--minutes", type=int, default=8)
    gate.add_argument("--meta-file", default=None, help="path to the previous dist meta.json")

    build = sub.add_parser("build", help="fetch, test, select and render dist files")
    build.add_argument("--sources", default="sources.yml")
    build.add_argument("--out", default="dist-out")
    build.add_argument("--mihomo", default=os.environ.get("MIHOMO_BIN", "mihomo"))
    build.add_argument("--rounds", type=int, default=3)
    build.add_argument("--max-test", type=int, default=1200)
    build.add_argument("--target", type=int, default=150)
    build.add_argument("--min-publish", type=int, default=30)
    build.add_argument("--group-limit", type=int, default=150)
    build.add_argument("--timeout-ms", type=int, default=4000)
    build.add_argument("--workers", type=int, default=64)
    build.add_argument("--no-asn", action="store_true")
    build.add_argument("--no-blocklist", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "gate":
            # The workflow passes FORCE as 1 for manual forced runs.
            skip, reason = gate_from_env(args.meta_file, minutes=args.minutes)
            print(f"[gate] skip={str(skip).lower()} reason={reason}", flush=True)
            _append_github_output("skip", "true" if skip else "false")
            return 0
        if args.command == "build":
            meta = run_build(
                args.out, args.sources, mihomo_bin=args.mihomo, rounds=args.rounds,
                max_test=args.max_test, target=args.target, min_publish=args.min_publish,
                group_limit=args.group_limit, timeout_ms=args.timeout_ms, workers=args.workers,
                use_asn=not args.no_asn, use_blocklist=not args.no_blocklist,
            )
            print(f"[done] generated_at={meta['generated_at']} selected={meta['counts']['selected']} groups={meta['counts']['groups']}", flush=True)
            return 0
    except Exception as exc:  # noqa: BLE001
        print(f"[error] {exc}", file=sys.stderr, flush=True)
        return 1
    return 1
