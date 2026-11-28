"""Data access for the dashboard: small functions that return pandas DataFrames.

Kept separate from the UI (app.py) so they can be unit-tested without Streamlit.
Redis reads reuse the tested functions in src/redis_layer/redis_queries.py.
"""
import json
import os
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "redis_layer"))
import redis_queries as rq  # noqa: E402

MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27018")
REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379")
NEO4J_URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
NEO4J_AUTH = (os.environ.get("NEO4J_USER", "neo4j"), os.environ.get("NEO4J_PASSWORD", "iot23password"))
BENCH_DIR = ROOT / "benchmarks"


# ---- connections (the app caches these) -------------------------------------------------
def get_db():
    from pymongo import MongoClient
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=3000)
    client.admin.command("ping")
    return client["iot23"]


def get_redis():
    import redis
    r = redis.Redis.from_url(REDIS_URL, decode_responses=True)
    r.ping()
    return r


def get_neo4j():
    from neo4j import GraphDatabase
    driver = GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH)
    driver.verify_connectivity()
    return driver


# ---- MongoDB: provenance + quality -------------------------------------------------------
def load_captures(db):
    rows = list(db.captures.find({}, {"null_rate": 0, "detailed_labels": 0, "protocols": 0}))
    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows)
    df["capture"] = df["_id"]
    df["malicious"] = df["labels"].apply(lambda d: d.get("Malicious", 0))
    df["benign"] = df["labels"].apply(lambda d: d.get("Benign", 0))
    df["malicious_pct"] = (100 * df["malicious"] / df["inserted"]).round(2)
    df["start"] = pd.to_datetime(df["ts_min"], unit="s", utc=True)
    df["end"] = pd.to_datetime(df["ts_max"], unit="s", utc=True)
    df["sha256"] = df["sha256"].str[:12]
    cols = ["capture", "inserted", "malicious", "benign", "malicious_pct", "rejected_total",
            "label_case_fixed", "start", "end", "flows_per_second", "sha256"]
    return df[cols].sort_values("capture").reset_index(drop=True)


# ---- Redis: temporal counters, rankings --------------------------------------------------
def timeseries(r, capture, freq="1min"):
    rows = rq.flows_per_minute(r, capture)
    if not rows:
        return pd.DataFrame(columns=["benign", "malicious", "bytes"])
    df = pd.DataFrame(rows)
    df["time"] = pd.to_datetime(df["minute"], unit="s", utc=True)
    df["benign"] = df["flows"] - df["malicious"]
    return df.set_index("time")[["benign", "malicious", "bytes"]].resample(freq).sum()


def talkers(r, capture, n=10):
    rows = rq.top_talkers(r, capture, n)
    out = []
    for ip, flows in rows:
        mal = int(r.zscore(f"{rq.PREFIX}:talkers_mal:{capture}", ip) or 0)
        out.append({"host": ip, "flows": flows, "malicious": mal, "benign": flows - mal})
    return pd.DataFrame(out, columns=["host", "flows", "malicious", "benign"])


def malicious_ports(r, capture, n=10):
    return pd.DataFrame(rq.top_malicious_ports(r, capture, n), columns=["port", "flows"])


# ---- Neo4j: host graph -------------------------------------------------------------------
SCANNERS = """
MATCH (h:Host {capture_id: $c})-[r:COMMUNICATES_WITH]->()
RETURN h.ip AS host, count(r) AS out_degree, sum(r.flows) AS flows,
       sum(r.malicious_flows) AS malicious_flows
ORDER BY out_degree DESC LIMIT $n
"""


def graph_scanners(driver, capture, n=10):
    with driver.session() as s:
        rows = [x.data() for x in s.run(SCANNERS, c=capture, n=n)]
    return pd.DataFrame(rows, columns=["host", "out_degree", "flows", "malicious_flows"])


def graph_totals(driver):
    with driver.session() as s:
        nodes = s.run("MATCH (h:Host) RETURN count(h) AS c").single()["c"]
        rels = s.run("MATCH ()-[r:COMMUNICATES_WITH]->() RETURN count(r) AS c").single()["c"]
    return {"nodes": nodes, "relationships": rels}


# ---- ML + benchmark result files ---------------------------------------------------------
def load_ml(path=None):
    p = Path(path) if path else BENCH_DIR / "ml_results.csv"
    return pd.read_csv(p) if p.exists() else None


def ml_pivot(df, protocol, metric, features):
    d = df[(df["protocol"] == protocol) & (df["features"] == features)]
    d = d[d["n_pos"] > 0] if metric in ("precision", "recall", "f1", "roc_auc", "pr_auc") else d
    if d.empty:
        return pd.DataFrame()
    return d.pivot_table(index="fold", columns="model", values=metric, aggfunc="first")


def load_json(name):
    p = BENCH_DIR / name
    return json.loads(p.read_text()) if p.exists() else None


def mongo_speedups():
    a, b = load_json("mongo_no_index.json"), load_json("mongo_with_index.json")
    if not a or not b:
        return None
    rows = []
    for q, v in a["results"].items():
        x, y = v["median_s"], b["results"][q]["median_s"]
        rows.append({"query": q, "no_index_s": x, "with_index_s": y,
                     "speedup": round(x / y, 1) if y else None})
    return pd.DataFrame(rows)


def graph_comparison():
    g = load_json("graph_results.json")
    if not g:
        return None
    rows = [{"case": k.replace("g4_", ""), "capture": v["capture"], "host": v["host"],
             "answer_size": v["hosts_in_answer"], "identical": v["results_identical"],
             "neo4j_s": v["neo4j"]["median_s"], "mongodb_s": v["mongodb"]["median_s"]}
            for k, v in g.items() if k.startswith("g4_")]
    return pd.DataFrame(rows)


def redis_comparison():
    r = load_json("redis_results.json")
    if not r:
        return None
    return pd.DataFrame([{"query": k, "redis_ms": v["redis"]["median_ms"],
                          "mongodb_ms": v["mongodb"]["median_ms"], "ratio": v["ratio"]}
                         for k, v in r.items()])
