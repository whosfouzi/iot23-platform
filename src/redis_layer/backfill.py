"""Backfill Redis from MongoDB: per-minute counters, top talkers, malicious ports.

Aggregation is done inside MongoDB, results are written to Redis in bulk, then
validated against the provenance records (captures collection).

Usage:
    python3 src/redis_layer/backfill.py
"""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mongo"))
import queries  # noqa: E402

REDIS_URL = "redis://localhost:6379"
PREFIX = "iot"
GLOBAL_TALKERS = f"{PREFIX}:talkers:all"
CHUNK = 5000

MAL = {"$sum": {"$cond": ["$is_malicious", 1, 0]}}


def mongo_minutes(db, cid):
    """Flows / malicious / bytes per minute bucket (epoch seconds of the minute start)."""
    rows = db.flows.aggregate([
        {"$match": {"capture_id": cid}},
        {"$group": {"_id": {"$subtract": ["$ts", {"$mod": ["$ts", 60]}]},
                    "flows": {"$sum": 1}, "malicious": MAL,
                    "bytes": {"$sum": {"$add": [{"$ifNull": ["$orig_bytes", 0]},
                                                {"$ifNull": ["$resp_bytes", 0]}]}}}},
        {"$sort": {"_id": 1}},
    ], allowDiskUse=True)
    return [{"minute": int(round(r["_id"])), "flows": r["flows"],
             "malicious": r["malicious"], "bytes": r["bytes"]} for r in rows]


def mongo_talkers(db, cid):
    return list(db.flows.aggregate([
        {"$match": {"capture_id": cid}},
        {"$group": {"_id": "$src_ip", "flows": {"$sum": 1}, "malicious": MAL}},
    ], allowDiskUse=True))


def mongo_malicious_ports(db, cid):
    return list(db.flows.aggregate([
        {"$match": {"capture_id": cid, "is_malicious": True}},
        {"$group": {"_id": "$dst_port", "flows": {"$sum": 1}}},
    ], allowDiskUse=True))


def exact_minutes(db, cid):
    rows = db.exact_minutes.find({"capture_id": cid}, {"_id": 0, "minute": 1, "flows": 1, "malicious": 1, "bytes": 1}).sort("minute", 1)
    return list(rows)


def exact_talkers(db, cid):
    rows = db.exact_talkers.find({"capture_id": cid}, {"_id": 0, "src_ip": 1, "flows": 1, "malicious": 1})
    return [{"_id": r["src_ip"], "flows": r["flows"], "malicious": r["malicious"]} for r in rows]


def exact_malicious_ports(db, cid):
    rows = db.exact_mal_ports.find({"capture_id": cid}, {"_id": 0, "dst_port": 1, "flows": 1})
    return [{"_id": r["dst_port"], "flows": r["flows"]} for r in rows]


def _chunks(mapping, size=CHUNK):
    items = list(mapping.items())
    for i in range(0, len(items), size):
        yield dict(items[i:i + size])


def write_capture(r, cid, minutes, talkers, ports):
    """Replace everything stored in Redis for this capture (safe to re-run)."""
    old = list(r.scan_iter(f"{PREFIX}:min:{cid}:*"))
    fixed = [f"{PREFIX}:minutes:{cid}", f"{PREFIX}:talkers:{cid}",
             f"{PREFIX}:talkers_mal:{cid}", f"{PREFIX}:ports_mal:{cid}"]
    for i in range(0, len(old), 1000):
        r.delete(*old[i:i + 1000])
    r.delete(*fixed)
    stale = [m for m, _ in r.zscan_iter(GLOBAL_TALKERS, match=f"{cid}|*")]
    for i in range(0, len(stale), 1000):
        r.zrem(GLOBAL_TALKERS, *stale[i:i + 1000])

    pipe = r.pipeline(transaction=False)
    for m in minutes:
        pipe.hset(f"{PREFIX}:min:{cid}:{m['minute']}",
                  mapping={"flows": m["flows"], "malicious": m["malicious"], "bytes": m["bytes"]})
    pipe.zadd(f"{PREFIX}:minutes:{cid}", {str(m["minute"]): m["minute"] for m in minutes})
    pipe.execute()

    for chunk in _chunks({t["_id"]: t["flows"] for t in talkers}):
        r.zadd(f"{PREFIX}:talkers:{cid}", chunk)
    for chunk in _chunks({f"{cid}|{t['_id']}": t["flows"] for t in talkers}):
        r.zadd(GLOBAL_TALKERS, chunk)
    mal = {t["_id"]: t["malicious"] for t in talkers if t["malicious"] > 0}
    for chunk in _chunks(mal):
        r.zadd(f"{PREFIX}:talkers_mal:{cid}", chunk)
    for chunk in _chunks({str(p["_id"]): p["flows"] for p in ports}):
        r.zadd(f"{PREFIX}:ports_mal:{cid}", chunk)
    r.sadd(f"{PREFIX}:captures", cid)


def validate(r, db, cid, exact=False):
    """Compare Redis totals with the provenance record written at ingestion."""
    cap = db.captures.find_one({"_id": cid})
    if exact and "source_flows" in cap and "source_labels" in cap:
        exp_flows = sum(cap["source_labels"].values()) or cap["source_flows"]
        exp_mal = cap["source_labels"].get("Malicious", 0)
    else:
        exp_flows = cap["inserted"]
        exp_mal = cap["labels"].get("Malicious", 0)
    minutes = r.zrange(f"{PREFIX}:minutes:{cid}", 0, -1)
    pipe = r.pipeline(transaction=False)
    for m in minutes:
        pipe.hmget(f"{PREFIX}:min:{cid}:{m}", "flows", "malicious")
    rows = pipe.execute()
    got_flows = sum(int(f) for f, _ in rows)
    got_mal = sum(int(m) for _, m in rows)
    talk_total = int(sum(s for _, s in r.zscan_iter(f"{PREFIX}:talkers:{cid}")))
    ok = (got_flows == exp_flows and got_mal == exp_mal and talk_total == exp_flows)
    return ok, (exp_flows, got_flows, talk_total, exp_mal, got_mal)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--redis-url", default=REDIS_URL)
    args = ap.parse_args()

    import redis
    r = redis.Redis.from_url(args.redis_url, decode_responses=True)
    r.ping()
    db = queries.get_db()

    t_all = time.time()
    all_ok = True
    for cap in db.captures.find({}, {"_id": 1}).sort("_id", 1):
        cid = cap["_id"]
        t0 = time.time()
        use_exact = db.exact_minutes.count_documents({"capture_id": cid}, limit=1) > 0
        if use_exact:
            minutes, talkers, ports = exact_minutes(db, cid), exact_talkers(db, cid), exact_malicious_ports(db, cid)
        else:
            minutes, talkers, ports = mongo_minutes(db, cid), mongo_talkers(db, cid), mongo_malicious_ports(db, cid)
        write_capture(r, cid, minutes, talkers, ports)
        ok, (ef, gf, tt, em, gm) = validate(r, db, cid, exact=use_exact)
        all_ok &= ok
        src_tag = "exact" if use_exact else "flows"
        print(f"{cid:<32} [{src_tag}] minutes={len(minutes):>5} talkers={len(talkers):>6} ports={len(ports):>4} "
              f"{time.time() - t0:5.1f}s  check={'OK' if ok else 'MISMATCH'}"
              + ("" if ok else f"  expected flows/mal={ef}/{em} got flows/talkers/mal={gf}/{tt}/{gm}"))
    print(f"\nDone in {time.time() - t_all:.1f}s | all captures validated: {all_ok}")
    print(f"Redis keys: {r.dbsize()} | memory used: {r.info('memory')['used_memory_human']}")


if __name__ == "__main__":
    main()
