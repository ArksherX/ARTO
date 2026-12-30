#!/usr/bin/env python3
"""Helpers for backup.sh and restore.sh. Standard library only, so they run before anything is installed."""
import json
import shutil
import sys
import tarfile
import time
from pathlib import Path

LEDGER = "vestigia/data/vestigia_ledger.json"


def entries(folder):
    try:
        found = json.loads((Path(folder) / LEDGER).read_text())
    except (FileNotFoundError, ValueError):
        return []
    return found if isinstance(found, list) else []


def settled(folder):
    """The record is saved in two steps, the entries and then their last hash. True when a copy caught both."""
    path, found = Path(folder) / "vestigia/data/witness.hash", entries(folder)
    if not path.exists() or not found:
        return not (Path(folder) / LEDGER).exists() or bool(found)
    return path.read_text().strip() in ("", found[-1].get("integrity_hash", ""))


def copy(root, target, *folders):
    for _ in range(20):
        shutil.rmtree(target, ignore_errors=True)
        Path(target).mkdir(parents=True)
        for name in folders:
            if (Path(root) / name).is_dir():
                shutil.copytree(Path(root) / name, Path(target) / name, ignore=lambda _, names: [n for n in names if n.endswith(".tmp")])
        if settled(target):
            return 0
        time.sleep(0.3)
    sys.exit("The record kept changing while it was copied. Stop ARTO and run this again.")


def unpack(archive, target):
    """Only plain files and folders under arto/, so a doctored archive can't write anywhere else."""
    try:
        with tarfile.open(archive, "r:gz") as tar:
            for item in tar.getmembers():
                parts = Path(item.name).parts
                if not (item.isfile() or item.isdir()) or not parts or parts[0] != "arto" or ".." in parts:
                    sys.exit(f"This is not an ARTO backup (it holds {item.name!r}).")
                item.mode = 0o700 if item.isdir() else 0o600
                tar.extract(item, target)
    except (tarfile.TarError, EOFError, OSError) as error:
        sys.exit(f"This backup can't be read: {error}")


if __name__ == "__main__":
    command, *rest = sys.argv[1:]
    if command == "count":
        print(len(entries(rest[0])))
    else:
        {"copy": copy, "unpack": unpack}[command](*rest)
