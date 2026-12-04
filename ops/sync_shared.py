#!/usr/bin/env python3
"""
Copy shared packages into each service's Docker build context.

Each service image builds from its own directory, so code shared across the
suite is vendored into it. This keeps those copies identical to the source.

    python ops/sync_shared.py          # copy
    python ops/sync_shared.py --check  # CI: fail if any copy has drifted
"""

import argparse
import filecmp
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# (source package dir, destination dir)
VENDORED = [
    (ROOT / "escalation_contract" / "escalation_contract", ROOT / "verityflux-v2" / "escalation_contract"),
    (ROOT / "trajectory_metrics" / "trajectory_metrics", ROOT / "verityflux-v2" / "trajectory_metrics"),
]


def _py_files(d: Path):
    return sorted(p.relative_to(d) for p in d.rglob("*.py") if "__pycache__" not in p.parts)


def drift(src: Path, dst: Path):
    problems = []
    if not dst.is_dir():
        return [f"{dst.relative_to(ROOT)} missing"]
    src_files, dst_files = _py_files(src), _py_files(dst)
    for extra in sorted(set(dst_files) - set(src_files)):
        problems.append(f"{dst.relative_to(ROOT) / extra} not in source")
    for rel in src_files:
        if rel not in dst_files:
            problems.append(f"{dst.relative_to(ROOT) / rel} missing")
        elif not filecmp.cmp(src / rel, dst / rel, shallow=False):
            problems.append(f"{dst.relative_to(ROOT) / rel} differs from source")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    problems = []
    for src, dst in VENDORED:
        if args.check:
            problems += drift(src, dst)
            continue
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        print(f"synced {src.relative_to(ROOT)} -> {dst.relative_to(ROOT)}")
    if problems:
        print("Vendored copies are stale; run: python ops/sync_shared.py", file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
