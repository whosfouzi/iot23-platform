"""Ingestion pipeline: stream -> exact aggregates + reservoir sample -> parse/clean -> MongoDB.

Usage:
    python3 src/ingest/pipeline.py                                            # auto: archive if present, else captures/
    python3 src/ingest/pipeline.py --archive data/raw/iot_23_datasets_small.tar.gz
    python3 src/ingest/pipeline.py --input data/raw/captures                  # load extracted files into MongoDB
    python3 src/ingest/pipeline.py --input data/raw/captures --dry-run        # no database, just the report

Collections written (database 'iot23'):
    flows           : cleaned flows (full for captures <= max_flows, uniform reservoir sample otherwise)
    captures        : one document per capture = provenance, sampling metadata, exact source labels/conn_states
    rejects         : rows that failed parsing/validation (sample, max 1000 per capture)
    exact_minutes   : exact per-minute flow / malicious / byte counters from the full source stream
    exact_talkers   : exact per-source-IP flow / malicious counters from the full source stream
    exact_mal_ports : exact malicious destination-port counts from the full source stream
"""
import argparse
import hashlib
import math
import random
import sys
import tarfile
import time
from collections import Counter, defaultdict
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


def _parse_ts_seconds(ts_bytes):
    dot = ts_bytes.find(b".")
    if dot != -1 and ts_bytes[:dot].isdigit():
        return int(ts_bytes[:dot])
    if ts_bytes.isdigit():
        return int(ts_bytes)
    return int(float(ts_bytes))


def _stream_and_sample(byte_stream, max_flows, seed):
    """Stream raw bytes once, computing SHA-256, exact full-file aggregates, and up to
    max_flows uniformly sampled lines via Algorithm L.
    """
    h = hashlib.sha256()
    rng = random.Random(seed)
    source_labels = Counter()
    exact_minutes = defaultdict(lambda: [0, 0, 0])     # minute -> [flows, malicious, bytes]
    exact_talkers = defaultdict(lambda: [0, 0])        # src_ip -> [flows, malicious]
    exact_conn_states = defaultdict(lambda: [0, 0])    # conn_state -> [flows, malicious]
    exact_mal_ports = Counter()                        # dst_port -> malicious flows
    reservoir = []
    source_flows = 0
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

        source_flows += 1

        # Cheap exact aggregates directly from raw tab-separated Zeek columns
        parts = raw.rstrip(b"\r\n").split(b"\t")
        if len(parts) >= 21:
            tail = parts[20].split(None, 2) if len(parts) == 21 else b" ".join(parts[20:]).split(None, 2)
            if len(tail) == 3:
                lab_low = tail[1].lower()
                if lab_low in (b"malicious", b"benign"):
                    try:
                        ts_sec = _parse_ts_seconds(parts[0])
                        orig_b = 0 if parts[9] == b"-" else int(parts[9])
                        resp_b = 0 if parts[10] == b"-" else int(parts[10])
                        src_port = int(parts[3])
                        dst_port = int(parts[5])
                        if ts_sec > 0 and orig_b >= 0 and resp_b >= 0 and 0 <= src_port <= 65535 and 0 <= dst_port <= 65535:
                            is_mal = 1 if lab_low == b"malicious" else 0
                            source_labels["Malicious" if is_mal else "Benign"] += 1
                            minute = (ts_sec // 60) * 60
                            mm = exact_minutes[minute]
                            mm[0] += 1
                            mm[1] += is_mal
                            mm[2] += orig_b + resp_b
                            tt = exact_talkers[parts[2]]
                            tt[0] += 1
                            tt[1] += is_mal
                            cc = exact_conn_states[parts[11]]
                            cc[0] += 1
                            cc[1] += is_mal
                            if is_mal:
                                exact_mal_ports[dst_port] += 1
                    except ValueError:
                        pass

        # Uniform reservoir sampling (Algorithm L)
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

    return {
        "sha256": h.hexdigest(),
        "source_flows": source_flows,
        "source_labels": source_labels,
        "exact_minutes": exact_minutes,
        "exact_talkers": exact_talkers,
        "exact_conn_states": exact_conn_states,
        "exact_mal_ports": exact_mal_ports,
        "selected": reservoir,
    }


def _write_exact_aggregates(db, cid, exact):
    for coll in (db.exact_minutes, db.exact_talkers, db.exact_mal_ports):
        coll.delete_many({"capture_id": cid})

    min_docs = [{"capture_id": cid, "minute": m, "flows": v[0], "malicious": v[1], "bytes": v[2]}
                for m, v in sorted(exact["exact_minutes"].items())]
    talk_docs = [{"capture_id": cid, "src_ip": ip.decode("utf-8", "replace"), "flows": v[0], "malicious": v[1]}
                 for ip, v in exact["exact_talkers"].items()]
    port_docs = [{"capture_id": cid, "dst_port": str(p), "flows": cnt}
                 for p, cnt in exact["exact_mal_ports"].items()]

    if min_docs:
        db.exact_minutes.insert_many(min_docs, ordered=False)
    if talk_docs:
        db.exact_talkers.insert_many(talk_docs, ordered=False)
    if port_docs:
        db.exact_mal_ports.insert_many(port_docs, ordered=False)


def ingest_stream(cid, source_file, size_bytes, byte_stream, db=None, batch_size=20000, max_flows=0, seed=42):
    """Process one capture from a binary stream. db=None means dry run (nothing is written)."""
    t0 = time.time()

    if db is not None:  # makes re-runs safe: reload this capture from scratch
        db.flows.delete_many({"capture_id": cid})
        db.rejects.delete_many({"capture_id": cid})

    exact = _stream_and_sample(byte_stream, max_flows, seed)
    source_flows = exact["source_flows"]
    sampled = max_flows > 0 and source_flows > max_flows
    selected = exact["selected"]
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

    source_conn_states = [
        {"conn_state": cs.decode("utf-8", "replace"), "flows": v[0], "malicious": v[1]}
        for cs, v in sorted(exact["exact_conn_states"].items())
    ]

    elapsed = time.time() - t0
    report = {
        "_id": cid,
        "source_file": source_file,
        "sha256": exact["sha256"],
        "size_bytes": size_bytes,
        "ingested_at": datetime.now(timezone.utc),
        "sampled": sampled,
        "source_flows": source_flows,
        "lines_seen": source_flows,
        "inserted": inserted,
        "sampling_fraction": round(inserted / source_flows, 6) if source_flows else 1.0,
        "sample_method": "reservoir_L" if sampled else "full",
        "sample_seed": seed if sampled else None,
        "source_labels": dict(exact["source_labels"]),
        "source_conn_states": source_conn_states,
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
        _write_exact_aggregates(db, cid, exact)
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
    tag = f"/{r['source_flows']:,} ({r['sampling_fraction']:.2%})" if r.get("sampled") else " (full)"
    print(f"{r['_id']:<32} inserted={r['inserted']:>7}{tag:<22} rejected={r['rejected_total']:>3} "
          f"label_fixed={r['label_case_fixed']:>4} {r['seconds']:>5}s", flush=True)
    if r.get("sampled"):
        s_mal = r["source_labels"].get("Malicious", 0)
        p_mal = r["labels"].get("Malicious", 0)
        s_pct = 100 * s_mal / sum(r["source_labels"].values()) if r["source_labels"] else 0.0
        p_pct = 100 * p_mal / r["inserted"] if r["inserted"] else 0.0
        print(f"    source_labels={r['source_labels']} ({s_pct:.2f}% mal) vs "
              f"sample={r['labels']} ({p_pct:.2f}% mal)", flush=True)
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
        for coll in (db.exact_minutes, db.exact_talkers, db.exact_mal_ports):
            coll.create_index("capture_id")

    if archive_path is not None:
        if not archive_path.exists():
            sys.exit(f"Archive not found: {archive_path}")
        print(f"Streaming captures from archive {archive_path} (max_flows={args.max_flows}, seed={args.seed}) ...",
              flush=True)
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
    total_source = sum(r["source_flows"] for r in reports)
    n_sampled = sum(1 for r in reports if r["sampled"])
    print(f"\nTOTAL captures: {len(reports)} ({n_sampled} sampled, {len(reports) - n_sampled} full) | "
          f"flows {'(dry run) ' if db is None else ''}inserted: {total_inserted:,} / {total_source:,} source flows")


if __name__ == "__main__":
    main()
