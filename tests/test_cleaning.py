from datetime import datetime, timezone

import pytest

import pipeline
import zeek_parser as zp
from helpers import line, write_capture


def rec(**over):
    tail = over.pop("tail", None)
    return zp.parse_line(line(tail=tail, **over) if tail else line(**over))


def test_valid_flow_gets_derived_fields():
    r, reason, fixed = pipeline.clean(rec())
    assert reason is None and fixed is False
    assert r["is_malicious"] is True
    assert r["ts_date"] == datetime.fromtimestamp(r["ts"], tz=timezone.utc)
    assert r["ts_date"].tzinfo is not None


def test_lowercase_label_is_normalised_and_counted():
    r, reason, fixed = pipeline.clean(rec(tail="(empty)   benign   -"))
    assert reason is None and fixed is True
    assert r["label"] == "Benign" and r["is_malicious"] is False


def test_unknown_label_rejected():
    assert pipeline.clean(rec(tail="(empty)   Weird   x"))[1] == "unknown_label"


@pytest.mark.parametrize("port", [70000, -1])
def test_invalid_ports_rejected(port):
    r = rec()
    r["dst_port"] = port
    assert pipeline.clean(r)[1] == "invalid_port"


def test_missing_port_rejected():
    r = rec()
    r["src_port"] = None
    assert pipeline.clean(r)[1] == "invalid_port"


@pytest.mark.parametrize("field", ["duration", "orig_bytes", "resp_pkts"])
def test_negative_values_rejected(field):
    r = rec()
    r[field] = -1
    assert pipeline.clean(r)[1] == "negative_value"


def test_non_positive_timestamp_rejected():
    r = rec()
    r["ts"] = 0.0
    assert pipeline.clean(r)[1] == "invalid_timestamp"


def test_zero_values_are_accepted():
    r, reason, _ = pipeline.clean(rec(duration="0", orig_bytes="0"))
    assert reason is None


def _sample_file(tmp_path):
    return write_capture(tmp_path / "CTU-Test-1-1.conn.log.labeled", [
        line(uid="A1"),
        line(uid="A2", tail="(empty)   benign   -"),
        line(uid="A1"),                      # duplicate uid
        line(uid="A3", duration="-5"),       # negative duration
        "garbage",                           # malformed
    ])


def test_dry_run_report(tmp_path):
    rep = pipeline.ingest_capture(_sample_file(tmp_path), db=None)
    assert rep["_id"] == "CTU-Test-1-1"
    assert rep["inserted"] == 2 and rep["rejected_total"] == 3
    assert rep["reject_reasons"] == {"duplicate_uid": 1, "negative_value": 1, "parse_error": 1}
    assert rep["label_case_fixed"] == 1
    assert rep["labels"] == {"Malicious": 1, "Benign": 1}
    assert len(rep["sha256"]) == 64


def test_reload_is_idempotent(tmp_path):
    mongomock = pytest.importorskip("mongomock")
    db = mongomock.MongoClient()["iot23"]
    f = _sample_file(tmp_path)
    for _ in range(2):
        pipeline.ingest_capture(f, db)
    assert db.flows.count_documents({}) == 2
    assert db.captures.count_documents({}) == 1
    assert db.rejects.count_documents({}) == 3
