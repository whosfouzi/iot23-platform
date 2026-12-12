"""Replay a capture through a Redis Stream and detect scanning hosts with a sliding window.

Producer: reads the flows of one capture from MongoDB in timestamp order and publishes them
          to the stream iot:stream:{capture}, sleeping (gap / speed) between events.
Consumer: a consumer group reads the stream, updates live per-minute counters and keeps, for
          every source host, the destinations seen in the last WINDOW seconds of capture time.
          A host reaching THRESHOLD distinct destinations inside the window raises an alert.

    python3 src/redis_layer/replay.py --capture CTU-IoT-Malware-Capture-3-1 --speed 600 --limit 20000
"""
import argparse
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mongo"))
import queries  # noqa: E402

REDIS_URL = "redis://localhost:6379"
GROUP = "detectors"


def k_stream(c): return f"iot:stream:{c}"
def k_stats(c): return f"iot:live:{c}:stats"
def k_min(c, m): return f"iot:live:{c}:min:{m}"
def k_minutes(c): return f"iot:live:{c}:minutes"
def k_win(c, src): return f"iot:live:{c}:win:{src}"
def k_alerts(c): return f"iot:live:{c}:alerts"
def k_alert_info(c): return f"iot:live:{c}:alert_info"


def reset(r, cid):
    keys = list(r.scan_iter(f"iot:live:{cid}:*")) + [k_stream(cid)]
    for i in range(0, len(keys), 500):
        r.delete(*keys[i:i + 500])


def produce(db, r, cid, speed=500.0, limit=30000, sleep=time.sleep, stop=None, max_gap=0.5):
    """Publish the flows of a capture in time order. Returns the number of events published."""
    stop = stop or threading.Event()
    proj = {"_id": 0, "ts": 1, "src_ip": 1, "dst_ip": 1, "dst_port": 1, "is_malicious": 1,
            "orig_bytes": 1, "resp_bytes": 1}
    cur = db.flows.find({"capture_id": cid}, proj).sort("ts", 1)
    if limit:
        cur = cur.limit(limit)
    n, prev = 0, None
    for d in cur:
        if stop.is_set():
            break
        if prev is not None and speed > 0:
            gap = min((d["ts"] - prev) / speed, max_gap)
            if gap > 0:
                sleep(gap)
        prev = d["ts"]
        r.xadd(k_stream(cid), {"ts": repr(d["ts"]), "src": d["src_ip"], "dst": d["dst_ip"],
                               "port": d.get("dst_port") or 0, "mal": int(bool(d["is_malicious"])),
                               "bytes": (d.get("orig_bytes") or 0) + (d.get("resp_bytes") or 0)},
               maxlen=50000, approximate=True)
        n += 1
    return n


def process(r, cid, f, window_s=60, threshold=30):
    """Handle one event: live counters + sliding-window fan-out check. True if the host is alerting."""
    ts, src, dst = float(f["ts"]), f["src"], f["dst"]
    minute = int(ts // 60) * 60
    wk = k_win(cid, src)
    pipe = r.pipeline(transaction=False)
    pipe.hincrby(k_min(cid, minute), "flows", 1)
    pipe.hincrby(k_min(cid, minute), "malicious", int(f["mal"]))
    pipe.hincrby(k_min(cid, minute), "bytes", int(f["bytes"]))
    pipe.zadd(k_minutes(cid), {str(minute): minute})
    pipe.hincrby(k_stats(cid), "processed", 1)
    pipe.zadd(wk, {dst: ts})                       # same destination again -> score updated, not duplicated
    pipe.zremrangebyscore(wk, "-inf", ts - window_s)
    pipe.expire(wk, 3600)
    pipe.zcard(wk)
    n = pipe.execute()[-1]
    if n < threshold:
        return False
    prev = r.zscore(k_alerts(cid), src)
    if prev is None:
        r.hset(k_alert_info(cid), src, ts)         # capture time of the first alert
    if prev is None or n > prev:
        r.zadd(k_alerts(cid), {src: n})            # keep the peak fan-out
    return True


def ensure_group(r, cid):
    try:
        r.xgroup_create(k_stream(cid), GROUP, id="0", mkstream=True)
    except Exception as e:
        if "BUSYGROUP" not in str(e):
            raise


def consume(r, cid, done, window_s=60, threshold=30, consumer="c1", block_ms=200, count=200):
    ensure_group(r, cid)
    stream, finishing = k_stream(cid), False
    while True:
        res = r.xreadgroup(GROUP, consumer, {stream: ">"}, count=count, block=None if finishing else block_ms)
        if not res:
            if finishing:
                break                               # producer finished and a last read found nothing
            finishing = done.is_set()
            continue
        ids = []
        for _, msgs in res:
            for mid, fields in msgs:
                process(r, cid, fields, window_s, threshold)
                ids.append(mid)
        if ids:
            r.xack(stream, GROUP, *ids)


def run_replay(db, r, cid, speed=500.0, limit=30000, window_s=60, threshold=30, sleep=time.sleep, block_ms=200):
    reset(r, cid)
    total = db.flows.count_documents({"capture_id": cid})
    total = min(total, limit) if limit else total
    r.hset(k_stats(cid), mapping={"state": "running", "total": total, "processed": 0, "speed": speed,
                                  "window_s": window_s, "threshold": threshold, "started_at": time.time()})
    done, stop, box = threading.Event(), threading.Event(), {}

    def run_producer():
        try:
            box["published"] = produce(db, r, cid, speed, limit, sleep, stop)
        finally:
            done.set()

    t = threading.Thread(target=run_producer, daemon=True)
    t0 = time.time()
    t.start()
    try:
        consume(r, cid, done, window_s, threshold, block_ms=block_ms)
        r.hset(k_stats(cid), "state", "finished")
    except KeyboardInterrupt:
        stop.set()
        r.hset(k_stats(cid), "state", "stopped")
    t.join(timeout=5)
    return {"published": box.get("published", 0), "processed": int(r.hget(k_stats(cid), "processed") or 0),
            "alerts": r.zcard(k_alerts(cid)), "seconds": round(time.time() - t0, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--capture", default="CTU-IoT-Malware-Capture-3-1")
    ap.add_argument("--speed", type=float, default=600.0, help="capture seconds replayed per real second")
    ap.add_argument("--limit", type=int, default=20000, help="max events (0 = all)")
    ap.add_argument("--window", type=int, default=60, help="sliding window, in capture seconds")
    ap.add_argument("--threshold", type=int, default=30, help="distinct destinations in the window")
    ap.add_argument("--redis-url", default=REDIS_URL)
    a = ap.parse_args()
    import redis
    r = redis.Redis.from_url(a.redis_url, decode_responses=True)
    r.ping()
    db = queries.get_db()
    cap = db.captures.find_one({"_id": a.capture}, {"sampled": 1, "sampling_fraction": 1, "source_flows": 1})
    if cap and cap.get("sampled"):
        print(f"WARNING: {a.capture} is sampled ({cap.get('sampling_fraction', 0):.2%} of "
              f"{cap.get('source_flows', 0):,} flows); sliding-window scan counts reflect the sample only.",
              flush=True)
    print(f"Replaying {a.capture} (speed x{a.speed:g}, limit {a.limit}, window {a.window}s, threshold {a.threshold}) ...",
          flush=True)
    res = run_replay(db, r, a.capture, a.speed, a.limit, a.window, a.threshold)
    print(res)
    for ip, n in r.zrevrange(k_alerts(a.capture), 0, 9, withscores=True):
        print(f"  ALERT {ip}: peak {int(n)} distinct destinations in {a.window}s")


if __name__ == "__main__":
    main()
