import hashlib
import pytest

import zeek_parser as zp
from helpers import header, line, write_capture


def test_types_are_converted():
    r = zp.parse_line(line())
    assert r["ts"] == pytest.approx(1526756261.8665)
    assert r["src_ip"] == "192.168.2.5" and r["dst_ip"] == "200.168.87.203"
    assert r["src_port"] == 38792 and isinstance(r["src_port"], int)
    assert r["duration"] == pytest.approx(2.998333)
    assert r["proto"] == "tcp" and r["conn_state"] == "S0"


def test_zero_is_a_value_not_missing():
    r = zp.parse_line(line(orig_bytes="0", resp_bytes="0"))
    assert r["orig_bytes"] == 0 and r["resp_bytes"] == 0


def test_unset_fields_become_none():
    r = zp.parse_line(line(service="-", duration="-", orig_bytes="-", local_orig="-"))
    assert r["service"] is None and r["duration"] is None
    assert r["orig_bytes"] is None and r["local_orig"] is None


def test_booleans():
    assert zp.parse_line(line(local_orig="T"))["local_orig"] is True
    assert zp.parse_line(line(local_resp="F"))["local_resp"] is False
    with pytest.raises(zp.ParseError):
        zp.parse_line(line(local_orig="X"))


def test_glued_label_columns_split_on_spaces():
    r = zp.parse_line(line())
    assert r["tunnel_parents"] is None
    assert r["label"] == "Malicious" and r["detailed_label"] == "PartOfAHorizontalPortScan"


def test_label_columns_also_work_when_tab_separated():
    r = zp.parse_line(line(tail="(empty)\tMalicious\tC&C"))
    assert r["label"] == "Malicious" and r["detailed_label"] == "C&C"


def test_benign_has_no_detailed_label():
    r = zp.parse_line(line(tail="(empty)   Benign   -"))
    assert r["label"] == "Benign" and r["detailed_label"] is None


@pytest.mark.parametrize("bad", [
    "garbage line",
    line(src_port="abc"),
    line(duration="1.2.3"),
    line(tail="(empty)   -   -"),          # missing label
])
def test_malformed_lines_raise_parse_error(bad):
    with pytest.raises(zp.ParseError):
        zp.parse_line(bad)


def test_header_check():
    fields_line = [l for l in header().split("\n") if l.startswith("#fields")][0]
    zp.check_header(fields_line)  # must not raise
    with pytest.raises(zp.ParseError):
        zp.check_header("#fields\tts\tuid\tWRONG")


def test_parse_file_skips_comments_and_reports_rejects(tmp_path):
    p = write_capture(tmp_path / "CTU-Test-1-1.conn.log.labeled",
                      [line(uid="A1"), "this is not a flow", line(uid="A2")])
    out = list(zp.parse_file(p))
    ok = [o for o in out if o[1] is not None]
    bad = [o for o in out if o[1] is None]
    assert len(ok) == 2 and len(bad) == 1
    assert bad[0][0] == 10      # 8 header lines + 1 valid data line before it => line 10
    assert "too few fields" in bad[0][2]


def test_parse_file_rejects_unexpected_header(tmp_path):
    p = tmp_path / "x.conn.log.labeled"
    p.write_text("#fields\tts\tuid\tNOPE\n" + line() + "\n")
    with pytest.raises(zp.ParseError):
        list(zp.parse_file(p))


def test_capture_id_from_path():
    assert zp.capture_id_from_path("data/CTU-IoT-Malware-Capture-3-1.conn.log.labeled") \
        == "CTU-IoT-Malware-Capture-3-1"


def test_capture_id_from_archive_member():
    assert zp.capture_id_from_archive_member(
        "opt/Malware-Project/BigDataset/IoTScenarios/CTU-Honeypot-Capture-7-1/Somfy-01/bro/conn.log.labeled"
    ) == "CTU-Honeypot-Capture-7-1"
    assert zp.capture_id_from_archive_member(
        "opt/Malware-Project/BigDataset/IoTScenarios/CTU-IoT-Malware-Capture-1-1/bro/conn.log.labeled"
    ) == "CTU-IoT-Malware-Capture-1-1"


def test_sha256_matches_hashlib_and_changes_with_content(tmp_path):
    p = tmp_path / "f.txt"
    p.write_bytes(b"hello")
    assert zp.sha256_file(p) == hashlib.sha256(b"hello").hexdigest()
    p.write_bytes(b"hello!")
    assert zp.sha256_file(p) != hashlib.sha256(b"hello").hexdigest()
