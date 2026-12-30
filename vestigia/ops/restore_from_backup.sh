#!/usr/bin/env bash
set -euo pipefail

BACKUP_ARCHIVE="${1:-}"
RESTORE_DIR="${2:-/tmp/vestigia_restore}"

if [[ -z "$BACKUP_ARCHIVE" ]]; then
  echo "Usage: restore_from_backup.sh <backup.tar.gz> [restore_dir]"
  exit 1
fi

mkdir -p "$RESTORE_DIR"
tar -xzf "$BACKUP_ARCHIVE" -C "$RESTORE_DIR"

echo "Unpacked to $RESTORE_DIR. Nothing has been put back into Vestigia yet:"
find "$RESTORE_DIR" \( -name vestigia_ledger.json -o -name vestigia_db.sql \) -print
echo "Next: stop Vestigia, copy the ledger file into its data folder, or load the .sql file into an empty database."
echo "For the full ARTO suite, use scripts/restore.sh in the repo root instead: it does all of it."
