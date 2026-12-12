import sys
from pathlib import Path

import pytest

mongomock = pytest.importorskip("mongomock")
pd = pytest.importorskip("pandas")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src" / "dashboard"))

import dash_data  # noqa: E402


def test_format_coverage():
    assert dash_data.format_coverage(False, 1.0) == "full (100%)"
    assert dash_data.format_coverage(True, 0.2) == "sampled (20.00%)"
    assert dash_data.format_coverage(True, 0.00272) == "sampled (0.27%)"
    assert dash_data.format_coverage(True, 0.00005) == "sampled (0.005%)"


def test_load_captures_representativeness_columns():
    db = mongomock.MongoClient()["iot23"]
    db.captures.insert_many([
        {
            "_id": "CTU-IoT-Malware-Capture-1-1",
            "sampled": True,
            "source_flows": 1000000,
            "inserted": 200000,
            "sampling_fraction": 0.2,
            "source_labels": {"Malicious": 535000, "Benign": 465000},
            "labels": {"Malicious": 107100, "Benign": 92900},
            "ts_min": 1525879831.0,
            "ts_max": 1526282655.0,
            "sha256": "a" * 64,
            "rejected_total": 0,
            "label_case_fixed": 0,
            "flows_per_second": 45000,
        },
        {
            "_id": "CTU-Honeypot-Capture-7-1",
            "sampled": False,
            "source_flows": 130,
            "inserted": 130,
            "sampling_fraction": 1.0,
            "source_labels": {"Benign": 130},
            "labels": {"Benign": 130},
            "ts_min": 1562137563.0,
            "ts_max": 1562163621.0,
            "sha256": "b" * 64,
            "rejected_total": 0,
            "label_case_fixed": 130,
            "flows_per_second": 20000,
        },
    ])
    df = dash_data.load_captures(db).set_index("capture")
    assert df.loc["CTU-IoT-Malware-Capture-1-1", "coverage"] == "sampled (20.00%)"
    assert df.loc["CTU-IoT-Malware-Capture-1-1", "source_malicious_pct"] == 53.5
    assert df.loc["CTU-IoT-Malware-Capture-1-1", "malicious_pct"] == 53.55
    assert df.loc["CTU-IoT-Malware-Capture-1-1", "sample_diff_pct"] == 0.05
    assert df.loc["CTU-Honeypot-Capture-7-1", "coverage"] == "full (100%)"
    assert bool(df.loc["CTU-Honeypot-Capture-7-1", "sampled"]) is False


def test_quality_detail_exposes_sampling_and_source_labels():
    db = mongomock.MongoClient()["iot23"]
    db.captures.insert_one({
        "_id": "CTU-IoT-Malware-Capture-35-1",
        "sampled": True,
        "source_flows": 1000000,
        "inserted": 200000,
        "sampling_fraction": 0.2,
        "sample_method": "reservoir_L",
        "source_labels": {"Malicious": 209000, "Benign": 791000},
        "labels": {"Malicious": 41800, "Benign": 158200},
        "rejected_total": 0,
        "reject_reasons": {},
        "label_case_fixed": 0,
        "null_rate": {"duration": 0.6},
        "protocols": {"tcp": 200000},
        "detailed_labels": {"C&C": 41800, "none": 158200},
    })
    qd = dash_data.quality_detail(db, "CTU-IoT-Malware-Capture-35-1")
    assert qd["sampled"] is True
    assert qd["coverage"] == "sampled (20.00%)"
    assert qd["source_flows"] == 1000000
    assert qd["source_labels"] == {"Malicious": 209000, "Benign": 791000}
    assert qd["labels"] == {"Malicious": 41800, "Benign": 158200}


def test_conn_state_matrix_prefers_exact_source_conn_states():
    db = mongomock.MongoClient()["iot23"]
    db.captures.insert_one({
        "_id": "CTU-IoT-Malware-Capture-34-1",
        "source_conn_states": [{"conn_state": "OTH", "flows": 1000, "malicious": 999}],
    })
    # Even if flows only has 4 rows, conn_state_matrix uses source_conn_states when available
    db.flows.insert_many([
        {"capture_id": "CTU-IoT-Malware-Capture-34-1", "conn_state": "OTH", "is_malicious": False},
    ])
    m = dash_data.conn_state_matrix(db).set_index("capture")
    assert m.loc["CTU-IoT-Malware-Capture-34-1", "flows"] == 1000
    assert m.loc["CTU-IoT-Malware-Capture-34-1", "malicious_pct"] == 99.9
