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
import replay as rp  # noqa: E402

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


def format_coverage(sampled, sampling_fraction):
    if not sampled:
        return "full (100%)"
    pct = 100 * float(sampling_fraction)
    return f"sampled ({pct:.2f}%)" if pct >= 0.01 else f"sampled ({pct:.3f}%)"


# ---- MongoDB: provenance + quality -------------------------------------------------------
def load_captures(db):
    rows = list(db.captures.find({}, {"null_rate": 0, "detailed_labels": 0, "protocols": 0, "source_conn_states": 0}))
    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows)
    df["capture"] = df["_id"]
    df["name"] = df["capture"].apply(capture_label)
    src_col = df["source_flows"] if "source_flows" in df.columns else (
        df["lines_seen"] if "lines_seen" in df.columns else df["inserted"]
    )
    df["source_flows"] = src_col.fillna(df["inserted"]).astype(int)
    df["raw_flows"] = df["source_flows"]
    df["sampled"] = df["sampled"].fillna(False).astype(bool) if "sampled" in df.columns else False
    if "sampling_fraction" in df.columns:
        df["sampling_fraction"] = df["sampling_fraction"].fillna(df["inserted"] / df["source_flows"]).astype(float)
    else:
        df["sampling_fraction"] = (df["inserted"] / df["source_flows"]).round(6)
    df["coverage"] = [format_coverage(s, f) for s, f in zip(df["sampled"], df["sampling_fraction"])]

    src_labels_col = df["source_labels"] if "source_labels" in df.columns else df["labels"]
    src_labels_list = [d if isinstance(d, dict) else lab for d, lab in zip(src_labels_col, df["labels"])]
    df["source_malicious"] = [int(d.get("Malicious", 0)) for d in src_labels_list]
    df["source_benign"] = [int(d.get("Benign", 0)) for d in src_labels_list]
    df["source_malicious_pct"] = (100 * df["source_malicious"] / df["source_flows"]).round(2)

    df["malicious"] = df["labels"].apply(lambda d: d.get("Malicious", 0))
    df["benign"] = df["labels"].apply(lambda d: d.get("Benign", 0))
    df["malicious_pct"] = (100 * df["malicious"] / df["inserted"]).round(2)
    df["sample_diff_pct"] = (df["malicious_pct"] - df["source_malicious_pct"]).round(3)
    df["start"] = pd.to_datetime(df["ts_min"], unit="s", utc=True)
    df["end"] = pd.to_datetime(df["ts_max"], unit="s", utc=True)
    df["sha256"] = df["sha256"].str[:12]
    cols = ["capture", "name", "coverage", "sampled", "source_flows", "raw_flows", "inserted", "sampling_fraction",
            "source_malicious", "source_benign", "source_malicious_pct",
            "malicious", "benign", "malicious_pct", "sample_diff_pct",
            "rejected_total", "label_case_fixed", "start", "end", "flows_per_second", "sha256"]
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


# ================================================================= added panels
CAPTURE_LABELS = {  # devices / malware families from the IoT-23 documentation
    "CTU-IoT-Malware-Capture-1-1": "1-1 Hide and Seek",
    "CTU-IoT-Malware-Capture-3-1": "3-1 Muhstik",
    "CTU-IoT-Malware-Capture-7-1": "7-1 Mirai",
    "CTU-IoT-Malware-Capture-8-1": "8-1 Hakai",
    "CTU-IoT-Malware-Capture-9-1": "9-1 Hajime",
    "CTU-IoT-Malware-Capture-17-1": "17-1 Kenjiro",
    "CTU-IoT-Malware-Capture-20-1": "20-1 Torii",
    "CTU-IoT-Malware-Capture-21-1": "21-1 Torii",
    "CTU-IoT-Malware-Capture-33-1": "33-1 Kenjiro",
    "CTU-IoT-Malware-Capture-34-1": "34-1 Mirai",
    "CTU-IoT-Malware-Capture-35-1": "35-1 Mirai",
    "CTU-IoT-Malware-Capture-36-1": "36-1 Okiru",
    "CTU-IoT-Malware-Capture-39-1": "39-1 IRCBot",
    "CTU-IoT-Malware-Capture-42-1": "42-1 Trojan",
    "CTU-IoT-Malware-Capture-43-1": "43-1 Mirai",
    "CTU-IoT-Malware-Capture-44-1": "44-1 Mirai",
    "CTU-IoT-Malware-Capture-48-1": "48-1 Mirai",
    "CTU-IoT-Malware-Capture-49-1": "49-1 Mirai",
    "CTU-IoT-Malware-Capture-52-1": "52-1 Mirai",
    "CTU-IoT-Malware-Capture-60-1": "60-1 Gafgyt",
    "CTU-Honeypot-Capture-4-1": "4-1 Philips Hue",
    "CTU-Honeypot-Capture-5-1": "5-1 Amazon Echo",
    "CTU-Honeypot-Capture-7-1": "7-1 Somfy",
}


def capture_label(cid):
    return CAPTURE_LABELS.get(cid, cid)


def quality_detail(db, capture):
    """Reject reasons, missing rates, protocol and label distributions of one capture (MongoDB: captures)."""
    doc = db.captures.find_one({"_id": capture})
    if not doc:
        return None
    missing = pd.DataFrame(sorted(doc.get("null_rate", {}).items(), key=lambda kv: -kv[1]),
                           columns=["field", "missing_pct"])
    missing["missing_pct"] = (100 * missing["missing_pct"]).round(2)
    protocols = pd.DataFrame(sorted(doc.get("protocols", {}).items(), key=lambda kv: -kv[1]),
                             columns=["protocol", "flows"])
    detailed = pd.DataFrame(sorted(doc.get("detailed_labels", {}).items(), key=lambda kv: -kv[1]),
                            columns=["detailed_label", "flows"])
    source_flows = doc.get("source_flows", doc.get("lines_seen", doc.get("inserted", 0)))
    inserted = doc.get("inserted", 0)
    sampled = bool(doc.get("sampled", False))
    sampling_fraction = doc.get("sampling_fraction", doc.get("sample_rate", (inserted / source_flows if source_flows else 1.0)))
    return {"rejected_total": doc.get("rejected_total", 0), "reject_reasons": doc.get("reject_reasons", {}),
            "label_case_fixed": doc.get("label_case_fixed", 0),
            "source_flows": source_flows,
            "lines_seen": source_flows,
            "inserted": inserted,
            "sampled": sampled,
            "coverage": format_coverage(sampled, sampling_fraction),
            "sample_method": doc.get("sample_method", "full"),
            "sampling_fraction": sampling_fraction,
            "source_labels": doc.get("source_labels", {}),
            "labels": doc.get("labels", {}),
            "missing": missing, "protocols": protocols, "detailed": detailed}


def conn_state_matrix(db):
    """Share of malicious flows per (capture, connection state): prefers exact source_conn_states when present."""
    docs = list(db.captures.find({"source_conn_states": {"$exists": True}}, {"source_conn_states": 1}))
    if docs:
        out = []
        for doc in docs:
            cid = doc["_id"]
            for row in doc.get("source_conn_states", []):
                flows = int(row["flows"])
                mal = int(row["malicious"])
                if flows > 0:
                    out.append({"capture": cid, "capture_name": capture_label(cid),
                                "conn_state": row["conn_state"], "flows": flows,
                                "malicious_pct": round(100 * mal / flows, 1)})
        return pd.DataFrame(out, columns=["capture", "capture_name", "conn_state", "flows", "malicious_pct"])

    rows = db.flows.aggregate([
        {"$group": {"_id": {"c": "$capture_id", "s": "$conn_state"}, "flows": {"$sum": 1},
                    "malicious": {"$sum": {"$cond": ["$is_malicious", 1, 0]}}}}], allowDiskUse=True)
    out = [{"capture": r["_id"]["c"], "capture_name": capture_label(r["_id"]["c"]), "conn_state": r["_id"]["s"],
            "flows": r["flows"], "malicious_pct": round(100 * r["malicious"] / r["flows"], 1)} for r in rows]
    return pd.DataFrame(out, columns=["capture", "capture_name", "conn_state", "flows", "malicious_pct"])


NEIGHBOURHOOD = """
MATCH (h:Host {uid: $uid})-[r:COMMUNICATES_WITH]-(o:Host)
RETURN startNode(r).ip AS src, endNode(r).ip AS dst, r.flows AS flows, r.malicious_flows AS malicious_flows
ORDER BY r.flows DESC LIMIT $n
"""


def graph_neighbourhood(driver, capture, ip, n=15):
    with driver.session() as s:
        rows = [x.data() for x in s.run(NEIGHBOURHOOD, uid=f"{capture}|{ip}", n=n)]
    return pd.DataFrame(rows, columns=["src", "dst", "flows", "malicious_flows"])


def to_dot(df, center_ip):
    """Graphviz DOT text: red edges carry at least one malicious flow, width grows with the flow count."""
    import math

    def q(x):
        return '"' + str(x).replace('"', "") + '"'

    lines = ["digraph G {", 'rankdir=LR; bgcolor="transparent";',
             'node [shape=ellipse, style=filled, fillcolor="#EEF2F7", fontname="Helvetica", fontsize=10];',
             'edge [fontname="Helvetica", fontsize=9];']
    for node in sorted(set(df["src"]) | set(df["dst"])):
        if node == center_ip:
            lines.append(f'{q(node)} [shape=box, fillcolor="#1F3A5F", fontcolor="white"];')
    for row in df.itertuples():
        mal = int(row.malicious_flows or 0)
        color = "#C0392B" if mal > 0 else "#7F8C8D"
        label = f"{int(row.flows)} flows" + (f", {mal} malicious" if mal else "")
        lines.append(f'{q(row.src)} -> {q(row.dst)} [label={q(label)}, color="{color}", '
                     f'penwidth={1 + math.log10(int(row.flows) + 1):.1f}];')
    lines.append("}")
    return "\n".join(lines)


def load_importance(path=None):
    p = Path(path) if path else BENCH_DIR / "ml_importance.csv"
    return pd.read_csv(p) if p.exists() else None


def importance_top(df, protocol, fold, model, features, n=12):
    d = df[(df["protocol"] == protocol) & (df["fold"] == fold) & (df["model"] == model) & (df["features"] == features)]
    return d.nlargest(n, "importance")[["feature", "importance"]].reset_index(drop=True)


def live_state(r, capture):
    """Everything the Live replay tab shows, read from the iot:live:* keys written by replay.py."""
    stats = r.hgetall(rp.k_stats(capture))
    minutes = r.zrange(rp.k_minutes(capture), 0, -1)
    series = pd.DataFrame(columns=["benign", "malicious"])
    if minutes:
        pipe = r.pipeline(transaction=False)
        for m in minutes:
            pipe.hgetall(rp.k_min(capture, m))
        rows = pipe.execute()
        df = pd.DataFrame([{"minute": int(m), "flows": int(h.get("flows", 0)), "malicious": int(h.get("malicious", 0))}
                           for m, h in zip(minutes, rows)])
        df["time"] = pd.to_datetime(df["minute"], unit="s", utc=True)
        df["benign"] = df["flows"] - df["malicious"]
        series = df.set_index("time")[["benign", "malicious"]]
    info = r.hgetall(rp.k_alert_info(capture))
    alerts = []
    for ip, n in r.zrevrange(rp.k_alerts(capture), 0, 19, withscores=True):
        alerts.append({"host": ip, "peak_distinct_destinations": int(n),
                       "first_alert_at": pd.to_datetime(float(info[ip]), unit="s", utc=True) if ip in info else None,
                       "confirmed_by_labels": int(r.zscore(f"{rq.PREFIX}:talkers_mal:{capture}", ip) or 0) > 0})
    return {"stats": stats, "series": series,
            "alerts": pd.DataFrame(alerts, columns=["host", "peak_distinct_destinations", "first_alert_at",
                                                    "confirmed_by_labels"])}
