"""Cypher queries on the host-communication graph + Mongo-vs-Neo4j comparison.

    python3 src/graph/graph_queries.py              # print the answers
    python3 src/graph/graph_queries.py --benchmark  # time them and compare with MongoDB
"""
import argparse
import json
import pprint
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mongo"))
import queries as mongo_queries  # noqa: E402

NEO4J_URI = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", "iot23password")
DEMO_CAPTURE = "CTU-IoT-Malware-Capture-3-1"
DEMO_HOST = "192.168.2.5"

# G1: hosts contacting the most distinct destinations (out-degree) -> scanners
TOP_SCANNERS = """
MATCH (h:Host)-[r:COMMUNICATES_WITH]->()
RETURN h.capture_id AS capture, h.ip AS host, count(r) AS out_degree,
       sum(r.flows) AS flows, sum(r.malicious_flows) AS malicious_flows
ORDER BY out_degree DESC LIMIT 10
"""

# G2: per capture, how many source hosts exist and how many sent malicious flows
HOSTS_PER_CAPTURE = """
MATCH (h:Host)-[r:COMMUNICATES_WITH]->()
WITH h.capture_id AS capture, h, sum(r.malicious_flows) AS m, sum(r.flows) AS f
RETURN capture, count(h) AS source_hosts,
       sum(CASE WHEN m > 0 THEN 1 ELSE 0 END) AS hosts_with_malicious_flows,
       sum(m) AS malicious_flows, sum(f) AS flows
ORDER BY capture
"""

# G3: destinations contacted by the largest number of different sources
SHARED_TARGETS = """
MATCH (s:Host)-[:COMMUNICATES_WITH]->(d:Host)
WITH d, count(s) AS n_sources
WHERE n_sources > 1
RETURN d.capture_id AS capture, d.ip AS destination, n_sources
ORDER BY n_sources DESC, destination LIMIT 10
"""

# G4: hosts that contacted the same destinations as a given host (2-hop pattern)
SHARED_DESTINATIONS = """
MATCH (a:Host {uid: $uid})-[:COMMUNICATES_WITH]->(d:Host)<-[:COMMUNICATES_WITH]-(b:Host)
WHERE b <> a
RETURN b.ip AS host, count(DISTINCT d) AS shared_destinations
ORDER BY shared_destinations DESC, host
"""

GRAPH_QUERIES = {
    "g1_top_scanners": (TOP_SCANNERS, {}),
    "g2_hosts_per_capture": (HOSTS_PER_CAPTURE, {}),
    "g3_shared_targets": (SHARED_TARGETS, {}),
}

# Host with the most co-hosts (hosts sharing at least one destination) in a capture
PICK_HOST = """
MATCH (a:Host {capture_id: $c})-[:COMMUNICATES_WITH]->(d:Host)<-[:COMMUNICATES_WITH]-(b:Host)
WHERE a <> b
RETURN a.ip AS host, count(DISTINCT b) AS co_hosts
ORDER BY co_hosts DESC, host LIMIT 1
"""
SMALL_CAPTURE = "CTU-Honeypot-Capture-5-1"


def g4_cases(driver):
    """G4 is run on two cases: a big fan-out host (empty answer) and a small, non-empty one."""
    cases = [("large_fanout_host", DEMO_CAPTURE, DEMO_HOST)]
    picked = run_cypher(driver, PICK_HOST, c=SMALL_CAPTURE)
    if picked:
        cases.append(("small_capture_host", SMALL_CAPTURE, picked[0]["host"]))
    return cases


def run_cypher(driver, query, **params):
    with driver.session() as session:
        return [r.data() for r in session.run(query, **params)]


def mongo_shared_destinations(db, capture_id=DEMO_CAPTURE, ip=DEMO_HOST):
    """Same question as G4, answered in MongoDB (needs two steps, no native traversal)."""
    dsts = db.flows.distinct("dst_ip", {"capture_id": capture_id, "src_ip": ip})
    rows = db.flows.aggregate([
        {"$match": {"capture_id": capture_id, "dst_ip": {"$in": dsts}, "src_ip": {"$ne": ip}}},
        {"$group": {"_id": {"s": "$src_ip", "d": "$dst_ip"}}},
        {"$group": {"_id": "$_id.s", "shared_destinations": {"$sum": 1}}},
        {"$sort": {"shared_destinations": -1, "_id": 1}},
    ], allowDiskUse=True)
    return [{"host": r["_id"], "shared_destinations": r["shared_destinations"]} for r in rows]


def timed(fn, repeats):
    times = []
    for _ in range(repeats):
        t = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t)
    return {"median_s": round(statistics.median(times), 4), "runs_s": [round(x, 4) for x in times]}


def benchmark(driver, db, repeats=3):
    results = {}
    for name, (q, params) in GRAPH_QUERIES.items():
        results[f"neo4j_{name}"] = timed(lambda q=q, p=params: run_cypher(driver, q, **p), repeats)
        r = results[f"neo4j_{name}"]
        print(f"neo4j  {name:<26} median {r['median_s']:>8.3f}s  runs {r['runs_s']}")

    print("\nG4 (shared destinations): Neo4j vs MongoDB")
    for label, capture, host in g4_cases(driver):
        uid = f"{capture}|{host}"
        n_res = run_cypher(driver, SHARED_DESTINATIONS, uid=uid)
        m_res = mongo_shared_destinations(db, capture, host)
        same = n_res == m_res
        n_t = timed(lambda: run_cypher(driver, SHARED_DESTINATIONS, uid=uid), repeats)
        m_t = timed(lambda: mongo_shared_destinations(db, capture, host), repeats)
        results[f"g4_{label}"] = {"capture": capture, "host": host, "hosts_in_answer": len(n_res),
                                  "results_identical": same, "neo4j": n_t, "mongodb": m_t}
        print(f"  [{label}] {capture} / {host}: answer has {len(n_res)} hosts, identical={same}")
        print(f"      Neo4j   median {n_t['median_s']:.3f}s  runs {n_t['runs_s']}")
        print(f"      MongoDB median {m_t['median_s']:.3f}s  runs {m_t['runs_s']}")

    Path("benchmarks").mkdir(exist_ok=True)
    Path("benchmarks/graph_results.json").write_text(json.dumps(results, indent=2))
    print("\nSaved benchmarks/graph_results.json")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark", action="store_true")
    ap.add_argument("--repeats", type=int, default=3)
    args = ap.parse_args()

    from neo4j import GraphDatabase
    driver = GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH)
    driver.verify_connectivity()
    db = mongo_queries.get_db()
    try:
        if args.benchmark:
            benchmark(driver, db, args.repeats)
        else:
            for name, (q, params) in GRAPH_QUERIES.items():
                print(f"\n=== {name} ===")
                pprint.pprint(run_cypher(driver, q, **params)[:12], width=110)
            for label, capture, host in g4_cases(driver):
                print(f"\n=== g4_shared_destinations [{label}] {capture} / {host} ===")
                pprint.pprint(run_cypher(driver, SHARED_DESTINATIONS, uid=f"{capture}|{host}")[:12], width=110)
    finally:
        driver.close()


if __name__ == "__main__":
    main()
