"""Analytical queries on the iot23.flows collection (MongoDB).

Run all of them and print results:
    python3 src/mongo/queries.py
"""
import pprint
from pymongo import MongoClient

MONGO_URI = "mongodb://localhost:27018"
DEMO_CAPTURE = "CTU-IoT-Malware-Capture-3-1"


def get_db(uri=MONGO_URI):
    return MongoClient(uri)["iot23"]


def attack_share_per_capture(db):
    """Q1: how many flows per capture, and what share is malicious?"""
    rows = list(db.flows.aggregate([
        {"$group": {"_id": "$capture_id",
                    "total": {"$sum": 1},
                    "malicious": {"$sum": {"$cond": ["$is_malicious", 1, 0]}}}},
        {"$sort": {"_id": 1}},
    ], allowDiskUse=True))
    for r in rows:
        r["malicious_pct"] = round(100 * r["malicious"] / r["total"], 2)
    return rows


def top_talkers(db, n=10):
    """Q2: source IPs that generate the most flows (with malicious count and bytes sent)."""
    return list(db.flows.aggregate([
        {"$group": {"_id": "$src_ip",
                    "flows": {"$sum": 1},
                    "malicious": {"$sum": {"$cond": ["$is_malicious", 1, 0]}},
                    "bytes_sent": {"$sum": {"$ifNull": ["$orig_bytes", 0]}}}},
        {"$sort": {"flows": -1}},
        {"$limit": n},
    ], allowDiskUse=True))


def protocol_breakdown(db):
    """Q3: flows, average duration and bytes per transport protocol."""
    return list(db.flows.aggregate([
        {"$group": {"_id": "$proto",
                    "flows": {"$sum": 1},
                    "avg_duration_s": {"$avg": "$duration"},
                    "bytes_sent": {"$sum": {"$ifNull": ["$orig_bytes", 0]}}}},
        {"$sort": {"flows": -1}},
    ], allowDiskUse=True))


def top_malicious_ports(db, n=10):
    """Q4: destination ports most targeted by malicious flows."""
    return list(db.flows.aggregate([
        {"$match": {"is_malicious": True}},
        {"$group": {"_id": "$dst_port", "flows": {"$sum": 1}}},
        {"$sort": {"flows": -1}},
        {"$limit": n},
    ], allowDiskUse=True))


def flows_per_minute(db, capture_id=DEMO_CAPTURE):
    """Q5: time-bucketed counts: flows per minute per label for one capture."""
    return list(db.flows.aggregate([
        {"$match": {"capture_id": capture_id}},
        {"$group": {"_id": {"minute": {"$dateToString": {"format": "%Y-%m-%d %H:%M", "date": "$ts_date"}},
                            "label": "$label"},
                    "flows": {"$sum": 1}}},
        {"$sort": {"_id.minute": 1}},
        {"$limit": 5000},
    ], allowDiskUse=True))


def scanner_fanout(db, min_destinations=100, n=10):
    """Q6: hosts contacting many distinct destinations (scanning behaviour)."""
    return list(db.flows.aggregate([
        {"$group": {"_id": {"src": "$src_ip", "dst": "$dst_ip"}}},
        {"$group": {"_id": "$_id.src", "distinct_destinations": {"$sum": 1}}},
        {"$match": {"distinct_destinations": {"$gte": min_destinations}}},
        {"$sort": {"distinct_destinations": -1}},
        {"$limit": n},
    ], allowDiskUse=True))


def telnet_attack_count(db):
    """Q7 (point query): malicious flows going to port 23 (Telnet, the classic Mirai target)."""
    return db.flows.count_documents({"dst_port": 23, "label": "Malicious"})


def capture_time_window(db, capture_id="CTU-IoT-Malware-Capture-1-1", seconds=60):
    """Q8 (range query): flows of one capture in the first N seconds."""
    start = db.captures.find_one({"_id": capture_id})["ts_min"]
    return db.flows.count_documents({"capture_id": capture_id,
                                     "ts": {"$gte": start, "$lt": start + seconds}})


def flows_to_host(db, ip="200.168.87.203"):
    """Q9 (point query): all flows going to one destination IP."""
    return db.flows.count_documents({"dst_ip": ip})


# name -> function; the benchmark runs every entry
QUERIES = {
    "q1_attack_share_per_capture": attack_share_per_capture,
    "q2_top_talkers": top_talkers,
    "q3_protocol_breakdown": protocol_breakdown,
    "q4_top_malicious_ports": top_malicious_ports,
    "q5_flows_per_minute": flows_per_minute,
    "q6_scanner_fanout": scanner_fanout,
    "q7_telnet_attack_count": telnet_attack_count,
    "q8_capture_time_window": capture_time_window,
    "q9_flows_to_host": flows_to_host,
}

if __name__ == "__main__":
    db = get_db()
    for name, fn in QUERIES.items():
        print(f"\n=== {name} ===")
        out = fn(db)
        pprint.pprint(out[:12] if isinstance(out, list) else out, width=110)
