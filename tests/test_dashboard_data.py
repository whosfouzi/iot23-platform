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
