"""Redis queries + timing comparison with the equivalent MongoDB aggregations.

    python3 src/redis_layer/redis_queries.py              # show answers
    python3 src/redis_layer/redis_queries.py --benchmark  # Redis vs MongoDB timings
"""
import argparse
import json
import pprint
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backfill  # noqa: E402
from backfill import PREFIX, REDIS_URL, queries  # noqa: E402

DEMO_CAPTURE = "CTU-IoT-Malware-Capture-3-1"


def top_talkers(r, capture=None, n=10):
    key = f"{PREFIX}:talkers:{capture}" if capture else backfill.GLOBAL_TALKERS
    return [(m, int(s)) for m, s in r.zrevrange(key, 0, n - 1, withscores=True)]


def top_malicious_talkers(r, capture, n=10):
    return [(m, int(s)) for m, s in r.zrevrange(f"{PREFIX}:talkers_mal:{capture}", 0, n - 1, withscores=True)]


def top_malicious_ports(r, capture, n=10):
    return [(m, int(s)) for m, s in r.zrevrange(f"{PREFIX}:ports_mal:{capture}", 0, n - 1, withscores=True)]


def flows_per_minute(r, capture, start=None, end=None):
    minutes = r.zrangebyscore(f"{PREFIX}:minutes:{capture}",
                              "-inf" if start is None else start, "+inf" if end is None else end)
    pipe = r.pipeline(transaction=False)
    for m in minutes:
        pipe.hgetall(f"{PREFIX}:min:{capture}:{m}")
    return [{"minute": int(m), "flows": int(h["flows"]), "malicious": int(h["malicious"]), "bytes": int(h["bytes"])}
            for m, h in zip(minutes, pipe.execute())]


def mongo_top_talkers(db, capture, n=10):
    rows = db.flows.aggregate([
        {"$match": {"capture_id": capture}},
        {"$group": {"_id": "$src_ip", "flows": {"$sum": 1}}},
        {"$sort": {"flows": -1, "_id": 1}}, {"$limit": n}], allowDiskUse=True)
    return [(r["_id"], r["flows"]) for r in rows]


def timed(fn, repeats):
    times = []
    for _ in range(repeats):
        t = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t)
    return {"median_ms": round(statistics.median(times) * 1000, 3)}


def benchmark(r, db):
    cid = DEMO_CAPTURE
    pairs = {
        "top10_talkers": (lambda: top_talkers(r, cid, 10), lambda: mongo_top_talkers(db, cid, 10)),
        "flows_per_minute": (lambda: flows_per_minute(r, cid), lambda: backfill.mongo_minutes(db, cid)),
    }
    results = {}
    print(f"{'query (capture 3-1)':<22}{'Redis':>12}{'MongoDB':>14}{'ratio':>10}")
    for name, (fr, fm) in pairs.items():
        tr, tm = timed(fr, 50), timed(fm, 3)
        ratio = tm["median_ms"] / tr["median_ms"] if tr["median_ms"] else float("inf")
        results[name] = {"redis": tr, "mongodb": tm, "ratio": round(ratio, 1)}
        print(f"{name:<22}{tr['median_ms']:>10.3f}ms{tm['median_ms']:>12.1f}ms{ratio:>9.0f}x")
    Path("benchmarks").mkdir(exist_ok=True)
    Path("benchmarks/redis_results.json").write_text(json.dumps(results, indent=2))
    print("\nSaved benchmarks/redis_results.json")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark", action="store_true")
    ap.add_argument("--redis-url", default=REDIS_URL)
    args = ap.parse_args()
    import redis
    r = redis.Redis.from_url(args.redis_url, decode_responses=True)
    r.ping()
    db = queries.get_db()
    if args.benchmark:
        benchmark(r, db)
        return
    print("=== global top talkers (capture|ip -> flows) ===")
    pprint.pprint(top_talkers(r, None, 8))
    print(f"\n=== top malicious talkers, {DEMO_CAPTURE} ===")
    pprint.pprint(top_malicious_talkers(r, DEMO_CAPTURE, 5))
    print(f"\n=== top malicious ports, {DEMO_CAPTURE} ===")
    pprint.pprint(top_malicious_ports(r, DEMO_CAPTURE, 5))
    print(f"\n=== first 5 minutes, {DEMO_CAPTURE} (epoch minute) ===")
    pprint.pprint(flows_per_minute(r, DEMO_CAPTURE)[:5])


if __name__ == "__main__":
    main()
