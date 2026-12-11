import sys
from pathlib import Path

import pytest

mongomock = pytest.importorskip("mongomock")
fakeredis = pytest.importorskip("fakeredis")
pd = pytest.importorskip("pandas")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src" / "dashboard"))
sys.path.insert(0, str(ROOT / "src" / "redis_layer"))
sys.path.insert(0, str(ROOT / "src" / "mongo"))

import backfill  # noqa: E402
import dash_data  # noqa: E402

CID = "CTU-IoT-Malware-Capture-3-1"


@pytest.fixture()
def stores():
    db = mongomock.MongoClient()["iot23"]
    r = fakeredis.FakeRedis(decode_responses=True)
    flows = []
    for i in range(120):
        mal = i % 3 != 0
        flows.append({"capture_id": CID, "ts": 1526756000.0 + i * 30, "src_ip": "192.168.2.%d" % (1 + i % 3),
                      "dst_port": 23 if mal else 80, "is_malicious": mal, "orig_bytes": 10, "resp_bytes": 5})
    db.flows.insert_many(flows)
    n_mal = sum(f["is_malicious"] for f in flows)
    db.captures.insert_one({"_id": CID, "inserted": 120, "labels": {"Malicious": n_mal, "Benign": 120 - n_mal},
                            "ts_min": 1526756000.0, "ts_max": 1526759570.0, "sha256": "a" * 64,
                            "rejected_total": 0, "label_case_fixed": 0, "flows_per_second": 1000})
    backfill.write_capture(r, CID, backfill.mongo_minutes(db, CID), backfill.mongo_talkers(db, CID),
                           backfill.mongo_malicious_ports(db, CID))
    return db, r, n_mal


def test_load_captures(stores):
    db, _, n_mal = stores
    df = dash_data.load_captures(db)
    assert list(df["capture"]) == [CID]
    assert df.loc[0, "malicious"] == n_mal
    assert df.loc[0, "malicious_pct"] == round(100 * n_mal / 120, 2)
    assert len(df.loc[0, "sha256"]) == 12


def test_load_captures_empty():
    assert dash_data.load_captures(mongomock.MongoClient()["iot23"]).empty


def test_timeseries_adds_up(stores):
    _, r, n_mal = stores
    ts = dash_data.timeseries(r, CID, "1min")
    assert int(ts["malicious"].sum()) == n_mal
    assert int(ts["benign"].sum()) == 120 - n_mal
    hourly = dash_data.timeseries(r, CID, "1h")
    assert int(hourly["malicious"].sum()) == n_mal          # resampling must not lose flows


def test_timeseries_unknown_capture(stores):
    _, r, _ = stores
    assert dash_data.timeseries(r, "nope").empty


def test_talkers_split_is_consistent(stores):
    _, r, _ = stores
    t = dash_data.talkers(r, CID, 10)
    assert (t["benign"] + t["malicious"] == t["flows"]).all()
    assert int(t["flows"].sum()) == 120


def test_malicious_ports(stores):
    _, r, n_mal = stores
    p = dash_data.malicious_ports(r, CID, 5)
    assert p.iloc[0]["port"] == "23" and p.iloc[0]["flows"] == n_mal


class _Result:
    def __init__(self, rows):
        self.rows = rows

    def __iter__(self):
        return iter([type("Rec", (), {"data": (lambda self, r=r: r)})() for r in self.rows])

    def single(self):
        return self.rows[0]


class _Session:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def run(self, query, **params):
        if "count(h) AS c" in query:
            return _Result([{"c": 668124}])
        if "count(r) AS c" in query:
            return _Result([{"c": 677554}])
        if "startNode(r)" in query:
            return _Result([{"src": "192.168.2.5", "dst": "8.8.8.8", "flows": 120, "malicious_flows": 100},
                            {"src": "192.168.2.3", "dst": "192.168.2.5", "flows": 7, "malicious_flows": 0}])
        return _Result([{"host": "192.168.2.5", "out_degree": 3, "flows": 9, "malicious_flows": 8}])


class _Driver:
    def session(self):
        return _Session()


def test_graph_helpers_shape_results():
    d = _Driver()
    assert dash_data.graph_totals(d) == {"nodes": 668124, "relationships": 677554}
    df = dash_data.graph_scanners(d, CID)
    assert list(df.columns) == ["host", "out_degree", "flows", "malicious_flows"]


def test_ml_pivot_hides_undefined_metrics():
    ml = pd.DataFrame([
        {"protocol": "cross_capture", "fold": "a", "features": "flow", "model": "RF", "f1": 0.9, "n_pos": 10, "fpr": 0.1},
        {"protocol": "cross_capture", "fold": "b", "features": "flow", "model": "RF", "f1": float("nan"), "n_pos": 0, "fpr": 0.2},
    ])
    f1 = dash_data.ml_pivot(ml, "cross_capture", "f1", "flow")
    assert list(f1.index) == ["a"]                      # fold without positives is dropped for F1
    fpr = dash_data.ml_pivot(ml, "cross_capture", "fpr", "flow")
    assert list(fpr.index) == ["a", "b"]                # but kept for the false-positive rate


# ---------------------------------------------------------------- added panels
import replay as rp  # noqa: E402


def test_quality_detail_and_unknown_capture():
    db = mongomock.MongoClient()["iot23"]
    db.captures.insert_one({"_id": "X", "rejected_total": 0, "reject_reasons": {}, "label_case_fixed": 3,
                            "null_rate": {"service": 0.3, "duration": 0.745}, "protocols": {"udp": 5, "tcp": 10},
                            "detailed_labels": {"none": 4, "C&C": 11}})
    q = dash_data.quality_detail(db, "X")
    assert list(q["missing"]["field"]) == ["duration", "service"]          # sorted, worst first
    assert q["missing"].loc[0, "missing_pct"] == 74.5
    assert list(q["protocols"]["protocol"]) == ["tcp", "udp"]
    assert q["label_case_fixed"] == 3 and q["reject_reasons"] == {}
    assert list(q["detailed"]["detailed_label"]) == ["C&C", "none"]
    assert dash_data.quality_detail(db, "missing") is None


def test_conn_state_matrix_shares_and_names():
    db = mongomock.MongoClient()["iot23"]
    flows = ([{"capture_id": CID, "conn_state": "OTH", "is_malicious": False}] * 4
             + [{"capture_id": "CTU-IoT-Malware-Capture-34-1", "conn_state": "OTH", "is_malicious": True}] * 3
             + [{"capture_id": "CTU-IoT-Malware-Capture-34-1", "conn_state": "OTH", "is_malicious": False}])
    db.flows.insert_many([dict(f) for f in flows])
    m = dash_data.conn_state_matrix(db).set_index("capture")
    assert m.loc[CID, "malicious_pct"] == 0.0 and m.loc[CID, "flows"] == 4
    assert m.loc["CTU-IoT-Malware-Capture-34-1", "malicious_pct"] == 75.0
    assert m.loc[CID, "capture_name"] == "3-1 Muhstik"


def test_capture_label_falls_back_to_id():
    assert dash_data.capture_label("CTU-Honeypot-Capture-7-1") == "7-1 Somfy"
    assert dash_data.capture_label("unknown") == "unknown"


def test_to_dot_colours_and_quoting():
    df = pd.DataFrame([{"src": "192.168.2.5", "dst": "fe80::1", "flows": 99, "malicious_flows": 5},
                       {"src": "10.0.0.1", "dst": "192.168.2.5", "flows": 3, "malicious_flows": 0}])
    dot = dash_data.to_dot(df, "192.168.2.5")
    assert dot.startswith("digraph G {") and dot.rstrip().endswith("}")
    assert '"fe80::1"' in dot                                              # IPv6 must be quoted
    assert 'fillcolor="#1F3A5F"' in dot                                    # selected host highlighted
    assert dot.count("#C0392B") == 1 and "5 malicious" in dot              # only the malicious edge is red
    assert "digraph" in dash_data.to_dot(pd.DataFrame(columns=["src", "dst", "flows", "malicious_flows"]), "x")


def test_graph_neighbourhood_shape():
    df = dash_data.graph_neighbourhood(_Driver(), CID, "192.168.2.5", 10)
    assert list(df.columns) == ["src", "dst", "flows", "malicious_flows"] and len(df) == 2


def test_importance_top_filters_and_orders():
    imp = pd.DataFrame([
        {"protocol": "cross_capture", "fold": "a", "features": "flow", "model": "RF", "feature": "proto", "importance": 0.6},
        {"protocol": "cross_capture", "fold": "a", "features": "flow", "model": "RF", "feature": "dst_port", "importance": 0.3},
        {"protocol": "cross_capture", "fold": "a", "features": "flow", "model": "XGB", "feature": "proto", "importance": 0.9},
        {"protocol": "cross_capture", "fold": "b", "features": "flow", "model": "RF", "feature": "proto", "importance": 0.1}])
    top = dash_data.importance_top(imp, "cross_capture", "a", "RF", "flow", n=5)
    assert list(top["feature"]) == ["proto", "dst_port"] and len(top) == 2


@pytest.fixture()
def live_stores():
    db = mongomock.MongoClient()["iot23"]
    r = fakeredis.FakeRedis(decode_responses=True)
    flows = [{"capture_id": CID, "ts": 1000.0 + i * 0.1, "src_ip": "192.168.2.5", "dst_ip": f"8.8.{i // 250}.{i % 250}",
              "dst_port": 23, "is_malicious": True, "orig_bytes": 10, "resp_bytes": 0} for i in range(80)]
    flows += [{"capture_id": CID, "ts": 1000.05 + i * 0.2, "src_ip": "192.168.2.3", "dst_ip": f"1.1.1.{i % 3}",
               "dst_port": 443, "is_malicious": False, "orig_bytes": 5, "resp_bytes": 5} for i in range(40)]
    db.flows.insert_many(flows)
    backfill.write_capture(r, CID, backfill.mongo_minutes(db, CID), backfill.mongo_talkers(db, CID),
                           backfill.mongo_malicious_ports(db, CID))       # ground truth ranking, as `make redis`
    return db, r, len(flows)


def test_live_state_after_replay(live_stores):
    db, r, n = live_stores
    assert dash_data.live_state(r, CID)["stats"] == {}                    # nothing replayed yet
    rp.run_replay(db, r, CID, speed=0, limit=0, window_s=60, threshold=30, sleep=lambda s: None, block_ms=10)
    st_ = dash_data.live_state(r, CID)
    assert int(st_["stats"]["processed"]) == n and st_["stats"]["state"] == "finished"
    assert int(st_["series"]["benign"].sum() + st_["series"]["malicious"].sum()) == n
    alerts = st_["alerts"]
    assert list(alerts["host"]) == ["192.168.2.5"]
    assert bool(alerts.loc[0, "confirmed_by_labels"]) is True              # compared with the true labels
