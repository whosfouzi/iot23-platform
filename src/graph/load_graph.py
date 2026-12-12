"""Build the Neo4j host-communication graph from the MongoDB flows.

Model:
    (:Host {uid, ip, capture_id})
    (:Host)-[:COMMUNICATES_WITH {flows, malicious_flows, bytes, protocols,
                                 dst_ports, n_dst_ports, first_ts, last_ts}]->(:Host)

One edge per (capture, source IP, destination IP). Nodes are keyed by
"capture_id|ip" because private IPs are reused across captures.

Usage:
    python3 src/graph/load_graph.py
"""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mongo"))
import queries  # noqa: E402  (reuses get_db)

NEO4J_URI = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", "iot23password")

EDGE_PIPELINE = [
    {"$group": {"_id": {"c": "$capture_id", "s": "$src_ip", "d": "$dst_ip"},
                "flows": {"$sum": 1},
                "malicious_flows": {"$sum": {"$cond": ["$is_malicious", 1, 0]}},
                "bytes": {"$sum": {"$add": [{"$ifNull": ["$orig_bytes", 0]},
                                            {"$ifNull": ["$resp_bytes", 0]}]}},
                "protocols": {"$addToSet": "$proto"},
                "dst_ports": {"$addToSet": "$dst_port"},
                "first_ts": {"$min": "$ts"},
                "last_ts": {"$max": "$ts"}}},
    {"$addFields": {"n_dst_ports": {"$size": "$dst_ports"}}},
    {"$addFields": {"dst_ports": {"$slice": ["$dst_ports", 10]}}},
]

LOAD_QUERY = """
UNWIND $rows AS row
MERGE (s:Host {uid: row.src_uid})
  ON CREATE SET s.ip = row.src_ip, s.capture_id = row.capture_id
MERGE (d:Host {uid: row.dst_uid})
  ON CREATE SET d.ip = row.dst_ip, d.capture_id = row.capture_id
CREATE (s)-[:COMMUNICATES_WITH {
    flows: row.flows, malicious_flows: row.malicious_flows, bytes: row.bytes,
    protocols: row.protocols, dst_ports: row.dst_ports, n_dst_ports: row.n_dst_ports,
    first_ts: row.first_ts, last_ts: row.last_ts}]->(d)
"""


def to_row(doc):
    k = doc["_id"]
    return {
        "capture_id": k["c"], "src_ip": k["s"], "dst_ip": k["d"],
        "src_uid": f'{k["c"]}|{k["s"]}', "dst_uid": f'{k["c"]}|{k["d"]}',
        "flows": doc["flows"], "malicious_flows": doc["malicious_flows"],
        "bytes": doc["bytes"],
        "protocols": [p for p in doc["protocols"] if p],
        "dst_ports": doc["dst_ports"], "n_dst_ports": doc["n_dst_ports"],
        "first_ts": doc["first_ts"], "last_ts": doc["last_ts"],
    }


def reset_graph(session):
    """Delete relationships then nodes in bounded batches so hub nodes never exhaust Neo4j memory."""
    while session.run("MATCH ()-[r]->() WITH r LIMIT 10000 DELETE r RETURN count(r) AS c").single()["c"] > 0:
        pass
    while session.run("MATCH (n) WITH n LIMIT 10000 DELETE n RETURN count(n) AS c").single()["c"] > 0:
        pass
    session.run("CREATE CONSTRAINT host_uid IF NOT EXISTS FOR (h:Host) REQUIRE h.uid IS UNIQUE").consume()


def load_edges(driver, docs, batch_size=5000, log_every=20):
    """Stream aggregated edge documents into Neo4j in batches. Returns number of edges."""
    total, batch, n_batches = 0, [], 0
    with driver.session() as session:
        def flush():
            nonlocal batch, total, n_batches
            if not batch:
                return
            session.execute_write(lambda tx, rows=batch: tx.run(LOAD_QUERY, rows=rows).consume())
            total += len(batch)
            n_batches += 1
            batch = []
            if n_batches % log_every == 0:
                print(f"  ... {total} edges loaded", flush=True)

        for doc in docs:
            batch.append(to_row(doc))
            if len(batch) >= batch_size:
                flush()
        flush()
    return total


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mongo-uri", default=queries.MONGO_URI)
    ap.add_argument("--neo4j-uri", default=NEO4J_URI)
    ap.add_argument("--batch-size", type=int, default=5000)
    args = ap.parse_args()

    from neo4j import GraphDatabase  # imported here so the file can be tested without the driver
    db = queries.get_db(args.mongo_uri)
    driver = GraphDatabase.driver(args.neo4j_uri, auth=NEO4J_AUTH)
    driver.verify_connectivity()

    t0 = time.time()
    with driver.session() as session:
        print("Resetting graph and creating constraint ...")
        reset_graph(session)

    print("Aggregating edges in MongoDB and loading into Neo4j ...", flush=True)
    n_edges = 0
    for cap in db.captures.find({}, {"_id": 1}).sort("_id", 1):
        cid = cap["_id"]
        cursor = db.flows.aggregate([{"$match": {"capture_id": cid}}] + EDGE_PIPELINE, allowDiskUse=True)
        sent = load_edges(driver, cursor, args.batch_size, log_every=50)
        n_edges += sent
        print(f"  {cid:<32} edges={sent:>7}", flush=True)

    with driver.session() as session:
        n_nodes = session.run("MATCH (h:Host) RETURN count(h) AS c").single()["c"]
        n_rels = session.run("MATCH ()-[r:COMMUNICATES_WITH]->() RETURN count(r) AS c").single()["c"]
    elapsed = time.time() - t0
    print(f"\nDone in {elapsed:.1f}s: {n_edges} aggregated edges sent, "
          f"{n_nodes} Host nodes, {n_rels} relationships in Neo4j")
    driver.close()


if __name__ == "__main__":
    main()
