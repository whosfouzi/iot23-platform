"""Ingestion pipeline: parse -> clean/validate -> quality report -> MongoDB.

Usage:
    python3 src/ingest/pipeline.py --input data/raw/captures            # load into MongoDB
    python3 src/ingest/pipeline.py --input data/raw/captures --dry-run  # no database, just the report

Collections written (database 'iot23'):
    flows    : one document per cleaned flow
    captures : one document per capture = provenance + quality report
    rejects  : rows that failed parsing/validation (sample, max 1000 per capture)
"""
import argparse
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from zeek_parser import parse_file, capture_id_from_path, sha256_file  # noqa: E402

LABELS = {"benign": "Benign", "malicious": "Malicious"}
NUM_FIELDS = ["duration", "orig_bytes", "resp_bytes", "missed_bytes",
              "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]
MAX_REJECT_SAMPLES = 1000


def clean(rec):
    """Validate and normalise one parsed flow.
    Returns (record, reject_reason, label_was_fixed)."""
    label = LABELS.get(str(rec["label"]).strip().lower())
    if label is None:
        return None, "unknown_label", False
    fixed = label != rec["label"]
    rec["label"] = label

    for p in ("src_port", "dst_port"):
        if rec[p] is None or not 0 <= rec[p] <= 65535:
            return None, "invalid_port", fixed
    if rec["ts"] <= 0:
        return None, "invalid_timestamp", fixed
    for f in NUM_FIELDS:
        if rec[f] is not None and rec[f] < 0:
            return None, "negative_value", fixed

    rec["is_malicious"] = label == "Malicious"
    rec["ts_date"] = datetime.fromtimestamp(rec["ts"], tz=timezone.utc)
    return rec, None, fixed


def ingest_capture(path, db=None, batch_size=20000):
    """Process one capture file. db=None means dry run (nothing is written)."""
    cid = capture_id_from_path(path)
    t0 = time.time()
    sha = sha256_file(path)

    if db is not None:  # makes re-runs safe: reload this capture from scratch
        db.flows.delete_many({"capture_id": cid})
        db.rejects.delete_many({"capture_id": cid})

    seen_uids = set()
    reasons, labels, details, protos, nulls = (Counter() for _ in range(5))
    reject_samples, batch = [], []
    lines_seen = inserted = label_fixed = 0
    ts_min = ts_max = None

    def flush():
        nonlocal batch, inserted
        if batch and db is not None:
            db.flows.insert_many(batch, ordered=False)
        inserted += len(batch)
        batch = []

    def reject(line_no, reason, detail=""):
        reasons[reason] += 1
        if len(reject_samples) < MAX_REJECT_SAMPLES:
            reject_samples.append({"capture_id": cid, "line_no": line_no,
                                   "reason": reason, "detail": detail})

    for line_no, rec, err in parse_file(path):
        lines_seen += 1
        if rec is None:
            reject(line_no, "parse_error", err)
            continue
        rec, reason, fixed = clean(rec)
        if reason:
            reject(line_no, reason)
            continue
        if rec["uid"] in seen_uids:
            reject(line_no, "duplicate_uid", rec["uid"])
            continue
        seen_uids.add(rec["uid"])
        label_fixed += fixed

        labels[rec["label"]] += 1
        details[(rec["detailed_label"] or "none").replace(".", "_")] += 1
        protos[rec["proto"] or "none"] += 1
        for k, v in rec.items():
            if v is None:
                nulls[k] += 1
        ts_min = rec["ts"] if ts_min is None else min(ts_min, rec["ts"])
        ts_max = rec["ts"] if ts_max is None else max(ts_max, rec["ts"])

        rec["capture_id"] = cid
        rec["line_no"] = line_no
        batch.append(rec)
        if len(batch) >= batch_size:
            flush()
    flush()

    elapsed = time.time() - t0
    report = {
        "_id": cid,
        "source_file": Path(path).name,
        "sha256": sha,
        "size_bytes": Path(path).stat().st_size,
        "ingested_at": datetime.now(timezone.utc),
        "lines_seen": lines_seen,
        "inserted": inserted,
        "rejected_total": sum(reasons.values()),
        "reject_reasons": dict(reasons),
        "label_case_fixed": label_fixed,
        "ts_min": ts_min,
        "ts_max": ts_max,
        "labels": dict(labels),
        "detailed_labels": dict(details),
        "protocols": dict(protos),
        "null_rate": {k: round(v / inserted, 4) for k, v in sorted(nulls.items())} if inserted else {},
        "seconds": round(elapsed, 2),
        "flows_per_second": round(inserted / elapsed) if elapsed > 0 else None,
    }
    if db is not None:
        if reject_samples:
            db.rejects.insert_many(reject_samples)
        db.captures.replace_one({"_id": cid}, report, upsert=True)
    return report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="data/raw/captures")
    ap.add_argument("--mongo-uri", default="mongodb://localhost:27018")
    ap.add_argument("--dry-run", action="store_true", help="parse and report only, no database")
    args = ap.parse_args()

    files = sorted(Path(args.input).glob("*.conn.log.labeled"))
    if not files:
        sys.exit(f"No *.conn.log.labeled files found in {args.input}")

    db = None
    if not args.dry_run:
        from pymongo import MongoClient  # imported here so --dry-run needs no install
        client = MongoClient(args.mongo_uri, serverSelectionTimeoutMS=5000)
        client.admin.command("ping")
        db = client["iot23"]

    total = 0
    for f in files:
        r = ingest_capture(f, db)
        total += r["inserted"]
        print(f"{r['_id']:<32} inserted={r['inserted']:>8}  rejected={r['rejected_total']:>5}  "
              f"label_fixed={r['label_case_fixed']:>5}  {r['seconds']:>6}s  labels={r['labels']}")
        if r["reject_reasons"]:
            print(f"    reject reasons: {r['reject_reasons']}")
    print(f"\nTOTAL flows {'(dry run) ' if db is None else ''}inserted: {total}")


if __name__ == "__main__":
    main()
