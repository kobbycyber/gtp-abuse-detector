#!/usr/bin/env python3
"""
Summarise a pinned comparator run.

For each input capture: Zeek analyzer/weird/tunnel outcomes, Suricata alert
count and SIDs, and for each tshark build the number of frames whose protocol
stack contains GTP once, twice (explicit nested decode) or ends in data.

    python3 eval/experiments/comparators_summary.py OUT_DIR > summary.json
"""
import collections
import glob
import json
import os
import sys

OUT = sys.argv[1]


def zeek_rows(path, field):
    if not os.path.exists(path):
        return []
    fields, rows = None, []
    for line in open(path, errors="replace"):
        if line.startswith("#fields"):
            fields = line.rstrip("\n").split("\t")[1:]
        elif not line.startswith("#") and fields:
            rec = dict(zip(fields, line.rstrip("\n").split("\t")))
            rows.append(rec.get(field, ""))
    return rows


def tshark(path):
    if not os.path.exists(path):
        return None
    c = collections.Counter()
    for line in open(path, errors="replace"):
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 2:
            continue
        protos = parts[1].split(":")
        n = protos.count("gtp")
        c["frames"] += 1
        c[f"gtp_x{n}"] += 1
        if protos and protos[-1] == "data":
            c["ends_in_data"] += 1
        if "gtp" in protos and protos.index("gtp") + 1 < len(protos):
            c["after_gtp=" + protos[protos.index("gtp") + 1]] += 1
    return dict(c)


res = {"images": open(os.path.join(OUT, "images.txt")).read().splitlines() if os.path.exists(os.path.join(OUT, "images.txt")) else [],
       "versions": {n: open(os.path.join(OUT, n)).read().strip() for n in ("zeek_version.txt", "suricata_version.txt", "tshark_version.txt")
                    if os.path.exists(os.path.join(OUT, n))},
       "ruleset": {"sha256": (open(os.path.join(OUT, "rules", "suricata.rules.sha256")).read().split() or [None])[0]
                   if os.path.exists(os.path.join(OUT, "rules", "suricata.rules.sha256")) else None,
                   "alert_rules_in_file": open(os.path.join(OUT, "rules", "enabled_alert_rules.txt")).read().strip()
                   if os.path.exists(os.path.join(OUT, "rules", "enabled_alert_rules.txt")) else None},
       "status_nonzero": [l.rstrip("\n").split("\t") for l in open(os.path.join(OUT, "status.tsv")) if l.count("\t") >= 2 and l.split("\t")[1] not in ("0", "")],
       "runs": {}}
for d in sorted(glob.glob(os.path.join(OUT, "runs", "**", "zeek"), recursive=True)):
    run = os.path.dirname(d)
    name = os.path.relpath(run, os.path.join(OUT, "runs"))
    fast = os.path.join(run, "suricata", "fast.log")
    alerts = [l for l in open(fast, errors="replace")] if os.path.exists(fast) else None
    sids = collections.Counter()
    for l in alerts or []:
        if "[1:" in l:
            sids[l.split("[1:")[1].split(":")[0]] += 1
    loaded = None
    slog = os.path.join(run, "suricata", "suricata.log")
    if os.path.exists(slog):
        for l in open(slog, errors="replace"):
            if "rules successfully loaded" in l or "signatures processed" in l:
                loaded = l.strip()[-160:]
    res["runs"][name] = {
        "zeek_analyzer_failures": dict(collections.Counter(zeek_rows(os.path.join(d, "analyzer.log"), "failure_reason"))),
        "zeek_weird": dict(collections.Counter(zeek_rows(os.path.join(d, "weird.log"), "name"))),
        "zeek_tunnel_types": dict(collections.Counter(zeek_rows(os.path.join(d, "tunnel.log"), "tunnel_type"))),
        "zeek_conn_entries": len(zeek_rows(os.path.join(d, "conn.log"), "uid")),
        "suricata_alerts": None if alerts is None else len(alerts), "suricata_sids": dict(sids), "suricata_rules_line": loaded,
        "tshark_4_2": tshark(os.path.join(run, "tshark42.tsv")), "tshark_new": tshark(os.path.join(run, "tsharknew.tsv")),
    }
print(json.dumps(res, indent=1))
