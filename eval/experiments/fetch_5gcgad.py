#!/usr/bin/env python3
"""
Fetch the University of Oulu 5G-CGAD deposit and verify every file.

doi:10.23729/fd-b9459ea4-88a7-35c2-992e-f178a294c12d (Fairdata dataset
5dad463d-0306-455f-b47a-bef771b819fc). Reads the live Metax file manifest,
compares it with a previously recorded copy, downloads each file through the
public Etsin download API, and checks size and SHA-256 against the provider's
manifest. Attack archives are unpacked; the benign archive stays packed and is
streamed by the evaluators. Writes DEST/verification.json.

    python3 eval/experiments/fetch_5gcgad.py DEST [--recorded MANIFEST.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import time
import urllib.request

DATASET = "5dad463d-0306-455f-b47a-bef771b819fc"
FILES_API = f"https://metax.fairdata.fi/v3/datasets/{DATASET}/files"
AUTH_API = "https://etsin.fairdata.fi/api/v3/download/authorize"
UA = {"User-Agent": "gtp-abuse-detector-fetch/1.0"}


def get_json(url, data=None):
    req = urllib.request.Request(url, data=data, headers={**UA, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.load(r)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("dest")
    ap.add_argument("--recorded", help="earlier Metax manifest record to compare with")
    a = ap.parse_args()
    os.makedirs(a.dest, exist_ok=True)
    live = get_json(FILES_API)
    files = live["results"] if isinstance(live, dict) and "results" in live else live
    files = [{k: f[k] for k in ("pathname", "filename", "size", "checksum")} for f in files]
    record = {"retrieved_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "files_api": FILES_API,
              "live_manifest": files, "downloads": []}
    if a.recorded:
        old = json.load(open(a.recorded))["fairdata_metax_dataset_manifest"]["files"]
        old = sorted(({k: f[k] for k in ("pathname", "size", "checksum")} for f in old), key=lambda f: f["pathname"])
        new = sorted(({k: f[k] for k in ("pathname", "size", "checksum")} for f in files), key=lambda f: f["pathname"])
        record["matches_recorded_manifest"] = old == new
    for f in sorted(files, key=lambda f: f["size"]):
        out = os.path.join(a.dest, f["filename"])
        expect = f["checksum"].split(":", 1)[1]
        entry = {"pathname": f["pathname"], "size": f["size"], "expected_sha256": expect}
        if not (os.path.exists(out) and os.path.getsize(out) == f["size"]):
            url = get_json(AUTH_API, json.dumps({"cr_id": DATASET, "file": f["pathname"]}).encode())["url"]
            t0 = time.time()
            subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", out + ".part", url], check=True)
            os.replace(out + ".part", out)
            entry["download_seconds"] = round(time.time() - t0, 1)
        got = sha256_file(out)
        entry.update({"sha256": got, "ok": got == expect and os.path.getsize(out) == f["size"]})
        record["downloads"].append(entry)
        print(json.dumps(entry), flush=True)
        if not entry["ok"]:
            raise SystemExit(f"checksum mismatch for {f['pathname']}")
    for f in files:
        name = f["filename"]
        if name.endswith(".tar.xz") and not name.startswith("benign"):
            # Each archive has a generic top-level folder (raw/, pcap_files/),
            # shared between scenarios, so unpack into a folder per archive:
            # DEST/gtp_encapsulation/raw/*.pcap, as run_external.sh expects.
            d = os.path.join(a.dest, name[:-7])
            if not os.path.isdir(d):
                os.makedirs(d)
                with tarfile.open(os.path.join(a.dest, name)) as tar:
                    tar.extractall(d, filter="data")
    record["all_ok"] = all(d["ok"] for d in record["downloads"])
    with open(os.path.join(a.dest, "verification.json"), "w") as fh:
        json.dump(record, fh, indent=1)
    print(json.dumps({"all_ok": record["all_ok"], "matches_recorded_manifest": record.get("matches_recorded_manifest")}))
    sys.exit(0 if record["all_ok"] else 1)


if __name__ == "__main__":
    main()
