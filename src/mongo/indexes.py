"""Create or drop indexes on iot23.flows (kept separate so we can benchmark with/without).

    python3 src/mongo/indexes.py create
    python3 src/mongo/indexes.py drop
"""
import sys
import time
from pymongo import MongoClient

INDEXES = [
    [("capture_id", 1), ("ts", 1)],
    [("label", 1)],
    [("detailed_label", 1)],
    [("src_ip", 1)],
    [("dst_ip", 1)],
    [("dst_port", 1)],
]

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("create", "drop"):
        sys.exit("usage: python3 src/mongo/indexes.py create|drop")
    flows = MongoClient("mongodb://localhost:27018")["iot23"].flows
    if sys.argv[1] == "drop":
        flows.drop_indexes()
        print("All indexes dropped (except _id).")
    else:
        for spec in INDEXES:
            t = time.time()
            name = flows.create_index(spec)
            print(f"created {name:<28} {time.time() - t:5.1f}s")
