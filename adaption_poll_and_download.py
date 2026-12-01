#!/usr/bin/env python3
"""Poll Adaption Invent runs and download completed datasets."""
import os, json, time, sys
sys.path.insert(0, os.path.expanduser("~/swarm-sprint/.venv-adaption/lib/python3.13/site-packages"))
from adaption import Client

MANIFEST = os.path.expanduser("~/ml-redteam/adaption_invent_manifest.json")
OUT_DIR = os.path.expanduser("~/ml-redteam/adaption_datasets")
os.makedirs(OUT_DIR, exist_ok=True)

client = Client(api_key=os.environ["ADAPTION_API_KEY"])
manifest = json.load(open(MANIFEST))

pending = []
done = []
failed = []

for name, info in manifest.items():
    if "id" not in info:
        failed.append((name, info.get("error", "no id")))
        continue

    ds_id = info["id"]
    out_path = os.path.join(OUT_DIR, f"{name}.jsonl")

    if os.path.exists(out_path):
        done.append((name, out_path))
        continue

    status = client.datasets.get_status(ds_id)
    print(f"{name}: {status.status}")

    if status.status in ("succeeded", "ready"):
        print(f"  Downloading {ds_id}...")
        resp = client.datasets.download(ds_id, file_format="jsonl")
        with open(out_path, "wb") as f:
            for chunk in resp.iter_bytes():
                f.write(chunk)
        resp.close()
        size = os.path.getsize(out_path)
        lines = sum(1 for _ in open(out_path))
        print(f"  Saved {out_path} ({lines} rows, {size/1024:.0f} KB)")
        done.append((name, out_path))
    elif status.status == "failed":
        failed.append((name, "generation failed"))
    else:
        pending.append(name)

print(f"\n=== Summary ===")
print(f"Done:    {len(done)}/10")
print(f"Pending: {len(pending)}/10")
print(f"Failed:  {len(failed)}/10")

if done:
    print(f"\nCompleted datasets:")
    for name, path in done:
        lines = sum(1 for _ in open(path))
        print(f"  {name}: {lines} rows")

if pending:
    print(f"\nStill running: {', '.join(pending)}")
    print("Re-run this script to check again.")
