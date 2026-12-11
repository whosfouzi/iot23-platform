import sys
from pathlib import Path

import pytest

mongomock = pytest.importorskip("mongomock")
fakeredis = pytest.importorskip("fakeredis")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src" / "redis_layer"))
sys.path.insert(0, str(ROOT / "src" / "mongo"))

import replay as rp  # noqa: E402

CID = "CTU-IoT-Malware-Capture-3-1"
NOSLEEP = lambda s: None  # noqa: E731


@pytest.fixture()
def stores():
    db = mongomock.MongoClient()["iot23"]
    r = fakeredis.FakeRedis(decode_responses=True)
    flows = []
    # scanner: 100 flows in 10 s, each to a different destination
    for i in range(100):
        flows.append({"capture_id": CID, "ts": 1000.0 + i * 0.1, "src_ip": "192.168.2.5", "dst_ip": f"8.8.{i // 250}.{i % 250}",
                      "dst_port": 23, "is_malicious": True, "orig_bytes": 10, "resp_bytes": None})
    # benign host: 50 flows, always the same 3 destinations
    for i in range(50):
        flows.append({"capture_id": CID, "ts": 1000.05 + i * 0.2, "src_ip": "192.168.2.3", "dst_ip": f"1.1.1.{i % 3}",
                      "dst_port": 443, "is_malicious": False, "orig_bytes": 5, "resp_bytes": 5})
    db.flows.insert_many(flows)
    return db, r, len(flows)


def test_replay_counts_everything_once(stores):
    db, r, n = stores
    res = rp.run_replay(db, r, CID, speed=0, limit=0, sleep=NOSLEEP, block_ms=10)
    assert res["published"] == n and res["processed"] == n
    total = sum(int(r.hget(rp.k_min(CID, int(m)), "flows")) for m in r.zrange(rp.k_minutes(CID), 0, -1))
    mal = sum(int(r.hget(rp.k_min(CID, int(m)), "malicious")) for m in r.zrange(rp.k_minutes(CID), 0, -1))
    assert total == n and mal == 100
    assert r.hget(rp.k_stats(CID), "state") == "finished"


def test_scanner_is_alerted_and_benign_host_is_not(stores):
    db, r, _ = stores
    rp.run_replay(db, r, CID, speed=0, limit=0, window_s=60, threshold=30, sleep=NOSLEEP, block_ms=10)
    alerts = dict(r.zrevrange(rp.k_alerts(CID), 0, -1, withscores=True))
    assert "192.168.2.5" in alerts and alerts["192.168.2.5"] >= 30
    assert "192.168.2.3" not in alerts


def test_window_forgets_old_destinations():
    r = fakeredis.FakeRedis(decode_responses=True)
    ev = lambda ts, dst: {"ts": str(ts), "src": "h", "dst": dst, "mal": 0, "bytes": 0}  # noqa: E731
    for i in range(10):
        rp.process(r, CID, ev(100.0 + i, f"d{i}"), window_s=60, threshold=50)
    assert r.zcard(rp.k_win(CID, "h")) == 10
    rp.process(r, CID, ev(1000.0, "late"), window_s=60, threshold=50)     # 900 s later: the old ones expire
    assert r.zcard(rp.k_win(CID, "h")) == 1


def test_same_destination_is_not_counted_twice():
    r = fakeredis.FakeRedis(decode_responses=True)
    for i in range(20):
        rp.process(r, CID, {"ts": str(1.0 + i), "src": "h", "dst": "same", "mal": 0, "bytes": 0}, 60, 5)
    assert r.zcard(rp.k_win(CID, "h")) == 1 and r.zcard(rp.k_alerts(CID)) == 0


def test_rerun_resets_live_state(stores):
    db, r, n = stores
    for _ in range(2):
        res = rp.run_replay(db, r, CID, speed=0, limit=0, sleep=NOSLEEP, block_ms=10)
    assert res["processed"] == n                      # not 2 * n


def test_limit_is_respected(stores):
    db, r, _ = stores
    res = rp.run_replay(db, r, CID, speed=0, limit=40, sleep=NOSLEEP, block_ms=10)
    assert res["published"] == 40 and res["processed"] == 40


def test_events_are_published_in_time_order(stores):
    db, r, _ = stores
    rp.produce(db, r, CID, speed=0, limit=0, sleep=NOSLEEP)
    ts = [float(f["ts"]) for _, f in r.xrange(rp.k_stream(CID))]
    assert ts == sorted(ts) and len(ts) == 150
