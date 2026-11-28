"""Export the ML feature table (Parquet) from MongoDB (+ Neo4j host degrees).

Columns:
  META     : identifiers kept for traceability. NEVER used as model inputs
             (IPs / capture / time identify the device -> label leakage).
  FLOW     : per-flow features (from MongoDB)
  GRAPH    : host-context features (from Neo4j), contain no label information
  TARGET   : y = 1 for Malicious, 0 for Benign

Usage:
    python3 src/ml/export_features.py            # flow + graph features
    python3 src/ml/export_features.py --no-graph # flow features only (no Neo4j needed)
"""
import argparse
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mongo"))
import queries  # noqa: E402

NEO4J_URI = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", "iot23password")

META = ["capture_id", "uid", "ts", "src_ip", "dst_ip", "label", "detailed_label"]
FLOW_NUMERIC = ["duration", "orig_bytes", "resp_bytes", "missed_bytes", "orig_pkts",
                "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "dst_port"]
FLOW_CATEGORICAL = ["proto", "conn_state", "service"]
FLOW_DERIVED = ["hist_len"]
GRAPH = ["src_out_degree", "src_in_degree", "dst_in_degree"]
TARGET = "y"

DEGREES = """
MATCH (h:Host)
RETURN h.capture_id AS capture_id, h.ip AS ip,
       COUNT { (h)-[:COMMUNICATES_WITH]->() } AS out_degree,
       COUNT { (h)<-[:COMMUNICATES_WITH]-() } AS in_degree
"""


def fetch_flows(db, cid):
    fields = set(META) | set(FLOW_NUMERIC) | set(FLOW_CATEGORICAL) | {"history", "is_malicious"}
    proj = {f: 1 for f in fields}
    proj["_id"] = 0
    df = pd.DataFrame(list(db.flows.find({"capture_id": cid}, proj, batch_size=20000)))
    df["hist_len"] = df["history"].fillna("").str.len()
    for c in FLOW_CATEGORICAL:
        df[c] = df[c].fillna("none")
    df[TARGET] = df["is_malicious"].astype(int)
    return df.drop(columns=["history", "is_malicious"])


def fetch_graph_degrees(driver):
    with driver.session() as s:
        rows = [r.data() for r in s.run(DEGREES)]
    return pd.DataFrame(rows)


def add_graph_features(df, graph_df):
    n = len(df)
    src = graph_df.rename(columns={"ip": "src_ip", "out_degree": "src_out_degree",
                                   "in_degree": "src_in_degree"})
    dst = graph_df[["capture_id", "ip", "in_degree"]].rename(
        columns={"ip": "dst_ip", "in_degree": "dst_in_degree"})
    df = df.merge(src, on=["capture_id", "src_ip"], how="left")
    df = df.merge(dst, on=["capture_id", "dst_ip"], how="left")
    assert len(df) == n, "merge changed the number of rows"
    return df


def summarize(df):
    rep = {"rows": int(len(df)), "malicious": int(df[TARGET].sum()),
           "per_capture": {}, "missing_rate": {}}
    for cid, g in df.groupby("capture_id"):
        rep["per_capture"][cid] = {"rows": int(len(g)), "malicious": int(g[TARGET].sum())}
    feats = [c for c in FLOW_NUMERIC + FLOW_CATEGORICAL + FLOW_DERIVED + GRAPH if c in df.columns]
    rep["missing_rate"] = {c: round(float(df[c].isna().mean()), 4) for c in feats}
    return rep


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-graph", action="store_true")
    ap.add_argument("--out", default="data/features/flows_features.parquet")
    args = ap.parse_args()

    db = queries.get_db()
    graph_df = None
    if not args.no_graph:
        from neo4j import GraphDatabase
        driver = GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH)
        driver.verify_connectivity()
        graph_df = fetch_graph_degrees(driver)
        driver.close()
        print(f"Neo4j: {len(graph_df)} host degree records")

    parts = []
    for cap in db.captures.find({}, {"_id": 1}).sort("_id", 1):
        cid = cap["_id"]
        df = fetch_flows(db, cid)
        if graph_df is not None:
            df = add_graph_features(df, graph_df)
        parts.append(df)
        print(f"{cid:<32} rows={len(df):>8}  malicious={int(df[TARGET].sum()):>8}")
    full = pd.concat(parts, ignore_index=True)

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    full.to_parquet(args.out, index=False)
    rep = summarize(full)
    Path(args.out).with_suffix(".report.json").write_text(json.dumps(rep, indent=2))
    print(f"\nWrote {args.out}: {rep['rows']} rows, {rep['malicious']} malicious "
          f"({100 * rep['malicious'] / rep['rows']:.1f}%), {full.shape[1]} columns")
    print("Missing rate per feature:")
    for k, v in rep["missing_rate"].items():
        print(f"   {k:<16}{v:>8.2%}")


if __name__ == "__main__":
    main()
