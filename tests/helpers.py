"""Builders for synthetic Zeek conn.log.labeled content used by the tests."""
from zeek_parser import ZEEK_COLUMNS

T = "\t"
NAMES = [name for _, name in ZEEK_COLUMNS]
BASE = ["1526756261.866500", "C9YvmJ3zxtuqxWxLW5", "192.168.2.5", "38792", "200.168.87.203",
        "59353", "tcp", "-", "2.998333", "0", "0", "S0", "-", "-", "0", "S", "3", "180", "0", "0"]
MALICIOUS_TAIL = "(empty)   Malicious   PartOfAHorizontalPortScan"


def fields(**over):
    base = dict(zip(NAMES, BASE))
    base.update({k: str(v) for k, v in over.items()})
    return [base[n] for n in NAMES]


def line(tail=MALICIOUS_TAIL, **over):
    """One data line: 20 tab-separated fields, then the 3 glued label columns."""
    return T.join(fields(**over)) + T + tail


def header():
    cols = T.join(z for z, _ in ZEEK_COLUMNS)
    return "\n".join([
        "#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-",
        "#path\tconn", "#open\t2018-05-21-20-52-40",
        "#fields\t" + cols + "\ttunnel_parents   label   detailed-label",
        "#types\ttime\tstring"])


def write_capture(path, data_lines):
    path.write_text(header() + "\n" + "\n".join(data_lines) + "\n#close\t2018-05-21-21-00-00\n")
    return path
