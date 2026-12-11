"""Ingestion pipeline: parse -> clean/validate -> quality report -> MongoDB.

Usage:
    python3 src/ingest/pipeline.py                                            # auto: archive if present, else captures/
    python3 src/ingest/pipeline.py --archive data/raw/iot_23_datasets_small.tar.gz
    python3 src/ingest/pipeline.py --input data/raw/captures                  # load extracted files into MongoDB
    python3 src/ingest/pipeline.py --input data/raw/captures --dry-run        # no database, just the report

Collections written (database 'iot23'):
    flows    : one document per cleaned flow
    captures : one document per capture = provenance + quality report
    rejects  : rows that failed parsing/validation (sample, max 1000 per capture)
"""
import argparse
import hashlib
import math
import random
import sys
import tarfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from zeek_parser import (  # noqa: E402
    ParseError,
    capture_id_from_archive_member,
    capture_id_from_path,
    check_header,
    parse_line,
)

LABELS = {"benign": "Benign", "malicious": "Malicious"}
RAW_LABEL_MAP = {b"benign": "Benign", b"malicious": "Malicious"}
NUM_FIELDS = ["duration", "orig_bytes", "resp_bytes", "missed_bytes",
              "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]
MAX_REJECT_SAMPLES = 1000
DEFAULT_ARCHIVE = Path("data/raw/iot_23_datasets_small.tar.gz")
DEFAULT_INPUT = Path("data/raw/captures")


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


def _reservoir_sample(byte_stream, max_flows, seed):
    """Stream raw bytes, compute sha256 + exact line/label totals, and keep up to
    max_flows data lines uniformly using Algorithm L.
    Returns (sha256_hex, lines_seen, source_labels, sampled_lines).
    """
    h = hashlib.sha256()
    rng = random.Random(seed)
    source_labels = Counter()
    reservoir = []
    lines_seen = 0
    w = 0.0
    skip = 0

    for line_no, raw in enumerate(byte_stream, start=1):
        h.update(raw)
        if raw.startswith(b"#"):
            if raw.startswith(b"#fields"):
                check_header(raw.decode("utf-8", errors="replace"))
            continue
        if not raw.strip():
            continue

        lines_seen += 1
        toks = raw.rsplit(None, 2)
        if len(toks) == 3:
            lab = RAW_LABEL_MAP.get(toks[1].lower())
            source_labels[lab or "other"] += 1

        if max_flows <= 0 or len(reservoir) < max_flows:
            reservoir.append((line_no, raw))
            if max_flows > 0 and len(reservoir) == max_flows:
                u = max(rng.random(), 1e-15)
                w = math.exp(math.log(u) / max_flows)
                u2 = max(rng.random(), 1e-15)
                skip = int(math.floor(math.log(u2) / math.log(1.0 - w)))
        else:
            if skip > 0:
                skip -= 1
            else:
                reservoir[rng.randrange(max_flows)] = (line_no, raw)
                u = max(rng.random(), 1e-15)
                w *= math.exp(math.log(u) / max_flows)
                u2 = max(rng.random(), 1e-15)
                skip = int(math.floor(math.log(u2) / math.log(1.0 - w)))

    return h.hexdigest(), lines_seen, source_labels, reservoir


def ingest_stream(cid, source_file, size_bytes, byte_stream, db=None, batch_size=20000, max_flows=0, seed=42):
    """Process one capture from a binary stream. db=None means dry run (nothing is written)."""
    t0 = time.time()

    if db is not None:  # makes re-runs safe: reload this capture from scratch
        db.flows.delete_many({"capture_id": cid})
        db.rejects.delete_many({"capture_id": cid})

    sha, lines_seen, source_labels, selected = _reservoir_sample(byte_stream, max_flows, seed)
    sampled = max_flows > 0 and lines_seen > max_flows
    if sampled:
        selected.sort(key=lambda item: item[0])

    seen_uids = set()
    reasons, labels, details, protos, nulls = (Counter() for _ in range(5))
    reject_samples, batch = [], []
    inserted = label_fixed = 0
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

    for line_no, raw in selected:
        line_str = raw.decode("utf-8", errors="replace")
        try:
            rec = parse_line(line_str)
        except ParseError as e:
            reject(line_no, "parse_error", f"{e} | raw: {line_str[:120]!r}")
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
        "source_file": source_file,
        "sha256": sha,
        "size_bytes": size_bytes,
        "ingested_at": datetime.now(timezone.utc),
        "lines_seen": lines_seen,
        "inserted": inserted,
        "sampled": sampled,
        "sample_method": "reservoir_L" if sampled else "full",
        "sample_rate": round(inserted / lines_seen, 6) if lines_seen else 1.0,
        "source_labels": dict(source_labels),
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


def ingest_capture(path, db=None, batch_size=20000, max_flows=0, seed=42):
    """Process one capture file. db=None means dry run (nothing is written)."""
    p = Path(path)
    with open(p, "rb") as f:
        return ingest_stream(
            capture_id_from_path(p), p.name, p.stat().st_size, f,
            db=db, batch_size=batch_size, max_flows=max_flows, seed=seed,
        )


def _print_report(r):
    tag = f"/{r['lines_seen']:,}" if r.get("sampled") else ""
    print(f"{r['_id']:<32} inserted={r['inserted']:>7}{tag:<12}  rejected={r['rejected_total']:>5}  "
          f"label_fixed={r['label_case_fixed']:>5}  {r['seconds']:>6}s  labels={r['labels']}", flush=True)
    if r["reject_reasons"]:
        print(f"    reject reasons: {r['reject_reasons']}", flush=True)


def ingest_archive(archive_path, db=None, batch_size=20000, max_flows=200000, seed=42):
    """Stream every conn.log.labeled capture inside a .tar.gz archive."""
    reports = []
    with tarfile.open(archive_path, "r|gz") as tf:
        for member in tf:
            if not member.isfile() or not member.name.endswith("conn.log.labeled"):
                continue
            cid = capture_id_from_archive_member(member.name)
            stream = tf.extractfile(member)
            r = ingest_stream(
                cid, Path(member.name).name, member.size, stream,
                db=db, batch_size=batch_size, max_flows=max_flows, seed=seed,
            )
            _print_report(r)
            reports.append(r)
    return reports


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=None, help="directory of *.conn.log.labeled files")
    ap.add_argument("--archive", default=None, help="tar.gz archive of IoT-23 captures")
    ap.add_argument("--max-flows", type=int, default=200000,
                    help="max flows kept per capture via Algorithm L sampling (0 = unlimited)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--mongo-uri", default="mongodb://localhost:27018")
    ap.add_argument("--dry-run", action="store_true", help="parse and report only, no database")
    args = ap.parse_args()

    archive_path = Path(args.archive) if args.archive else None
    input_dir = Path(args.input) if args.input else None
    if archive_path is None and input_dir is None:
        if DEFAULT_ARCHIVE.exists():
            archive_path = DEFAULT_ARCHIVE
        else:
            input_dir = DEFAULT_INPUT

    db = None
    if not args.dry_run:
        from pymongo import MongoClient  # imported here so --dry-run needs no install
        client = MongoClient(args.mongo_uri, serverSelectionTimeoutMS=5000)
        client.admin.command("ping")
        db = client["iot23"]

    if archive_path is not None:
        if not archive_path.exists():
            sys.exit(f"Archive not found: {archive_path}")
        print(f"Streaming captures from archive {archive_path} (max_flows={args.max_flows}) ...", flush=True)
        reports = ingest_archive(archive_path, db=db, max_flows=args.max_flows, seed=args.seed)
        if not reports:
            sys.exit(f"No conn.log.labeled files found in {archive_path}")
    else:
        files = sorted(input_dir.glob("*.conn.log.labeled"))
        if not files:
            sys.exit(f"No *.conn.log.labeled files found in {input_dir}")
        reports = []
        for f in files:
            r = ingest_capture(f, db=db, max_flows=args.max_flows, seed=args.seed)
            _print_report(r)
            reports.append(r)

    total_inserted = sum(r["inserted"] for r in reports)
    total_seen = sum(r["lines_seen"] for r in reports)
    print(f"\nTOTAL captures: {len(reports)} | flows {'(dry run) ' if db is None else ''}inserted: "
          f"{total_inserted:,} (from {total_seen:,} raw lines)")


if __name__ == "__main__":
    main()
