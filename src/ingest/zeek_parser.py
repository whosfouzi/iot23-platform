"""Parser for Zeek conn.log.labeled files (IoT-23 dataset).

Handles the format quirks of the raw files:
  * header lines starting with '#', and a '#close' line at the end
  * '-' = unset value, '(empty)' = empty set
  * the last 3 columns (tunnel_parents, label, detailed-label) are glued
    together with spaces instead of tabs

Usage (quick check on one file):
    python3 src/ingest/parser.py data/raw/captures/<file>.conn.log.labeled
"""
import hashlib
import sys
from collections import Counter
from pathlib import Path

# The first 20 Zeek columns, in file order, mapped to our field names.
ZEEK_COLUMNS = [
    ("ts", "ts"), ("uid", "uid"),
    ("id.orig_h", "src_ip"), ("id.orig_p", "src_port"),
    ("id.resp_h", "dst_ip"), ("id.resp_p", "dst_port"),
    ("proto", "proto"), ("service", "service"), ("duration", "duration"),
    ("orig_bytes", "orig_bytes"), ("resp_bytes", "resp_bytes"),
    ("conn_state", "conn_state"),
    ("local_orig", "local_orig"), ("local_resp", "local_resp"),
    ("missed_bytes", "missed_bytes"), ("history", "history"),
    ("orig_pkts", "orig_pkts"), ("orig_ip_bytes", "orig_ip_bytes"),
    ("resp_pkts", "resp_pkts"), ("resp_ip_bytes", "resp_ip_bytes"),
]
N_COLS = len(ZEEK_COLUMNS)

FLOAT_FIELDS = {"ts", "duration"}
INT_FIELDS = {"src_port", "dst_port", "orig_bytes", "resp_bytes", "missed_bytes",
              "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"}
BOOL_FIELDS = {"local_orig", "local_resp"}


class ParseError(ValueError):
    pass


def _clean(value):
    """'-' and '(empty)' mean 'no value'."""
    return None if value in ("-", "(empty)", "") else value


def check_header(fields_line):
    """Make sure the file's column order is the one we expect."""
    names = fields_line.rstrip("\n").split("\t")[1:]  # drop '#fields'
    expected = [z for z, _ in ZEEK_COLUMNS]
    if names[:N_COLS] != expected:
        raise ParseError(f"Unexpected column layout in header: {names[:N_COLS]}")


def parse_line(line):
    """Turn one data line into a dict. Raises ParseError if malformed."""
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) < N_COLS + 1:
        raise ParseError(f"too few fields: {len(parts)}")

    rec = {}
    for (_, name), raw in zip(ZEEK_COLUMNS, parts[:N_COLS]):
        val = _clean(raw)
        if val is not None:
            try:
                if name in FLOAT_FIELDS:
                    val = float(val)
                elif name in INT_FIELDS:
                    val = int(val)
                elif name in BOOL_FIELDS:
                    if val not in ("T", "F"):
                        raise ValueError(val)
                    val = val == "T"
            except ValueError:
                raise ParseError(f"bad value {raw!r} for {name}")
        rec[name] = val

    # Last 3 columns: tolerate spaces OR tabs between them.
    tail = " ".join(parts[N_COLS:]).split(None, 2)
    if len(tail) != 3:
        raise ParseError(f"cannot split label columns: {parts[N_COLS:]!r}")
    tunnel, label, detailed = tail
    rec["tunnel_parents"] = _clean(tunnel)
    rec["label"] = _clean(label)
    rec["detailed_label"] = _clean(detailed)

    if rec["label"] is None:
        raise ParseError("missing label")
    if rec["ts"] is None:
        raise ParseError("missing ts")
    return rec


def parse_stream(lines):
    """Yield (line_no, record, error) for every data line in a text stream.
    Exactly one of record / error is None."""
    for line_no, line in enumerate(lines, start=1):
        if line.startswith("#"):
            if line.startswith("#fields"):
                check_header(line)
            continue
        if not line.strip():
            continue
        try:
            yield line_no, parse_line(line), None
        except ParseError as e:
            yield line_no, None, f"{e} | raw: {line[:120]!r}"


def parse_file(path):
    """Yield (line_no, record, error) for every data line.
    Exactly one of record / error is None."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        yield from parse_stream(f)


def capture_id_from_path(path):
    """'CTU-IoT-Malware-Capture-3-1.conn.log.labeled' -> 'CTU-IoT-Malware-Capture-3-1'"""
    return Path(path).name.replace(".conn.log.labeled", "")


def capture_id_from_archive_member(member_name):
    """Extract capture ID from an archive path like '.../CTU-Honeypot-Capture-7-1/Somfy-01/bro/conn.log.labeled'."""
    for part in Path(member_name).parts:
        if part.startswith("CTU-"):
            return part
    return capture_id_from_path(member_name)


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 parser.py <file.conn.log.labeled>")
    path = sys.argv[1]
    ok, rejects, labels = 0, [], Counter()
    for line_no, rec, err in parse_file(path):
        if rec:
            ok += 1
            labels[(rec["label"], rec["detailed_label"])] += 1
        else:
            rejects.append((line_no, err))
    print(f"capture : {capture_id_from_path(path)}")
    print(f"sha256  : {sha256_file(path)}")
    print(f"parsed  : {ok}")
    print(f"rejected: {len(rejects)}")
    print("labels  :")
    for (lab, det), n in labels.most_common():
        print(f"   {n:>9}  {lab} / {det}")
    for line_no, err in rejects[:5]:
        print(f"   reject line {line_no}: {err}")
