"""Streamlit dashboard: MongoDB (quality), Redis (time series, rankings), Neo4j (graph), ML, benchmarks.

    make dashboard      # or: streamlit run src/dashboard/app.py
"""
import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dash_data  # noqa: E402

st.set_page_config(page_title="IoT-23 analytics", layout="wide")


@st.cache_resource
def db():
    return dash_data.get_db()


@st.cache_resource
def redis_client():
    return dash_data.get_redis()


@st.cache_resource
def graph():
    return dash_data.get_neo4j()


def safe(fn, hint):
    """Run a data call; on failure show a message for this panel only."""
    try:
        return fn()
    except Exception as e:  # one database being down must not break the whole page
        st.error(f"{hint}  ({type(e).__name__}: {str(e)[:150]})")
        return None


st.title("IoT-23 communications analytics")
st.caption("MongoDB: cleaned flows and quality | Redis: time series and rankings | "
           "Neo4j: host communication graph")

caps = safe(lambda: dash_data.load_captures(db()),
            "MongoDB is not reachable. Is `docker compose up -d` running?")
ids = list(caps["capture"]) if caps is not None and len(caps) else []

with st.sidebar:
    st.header("Capture")
    default = ids.index("CTU-IoT-Malware-Capture-3-1") if "CTU-IoT-Malware-Capture-3-1" in ids else 0
    cid = st.selectbox("Capture", ids, index=default) if ids else None
    st.caption("Panels in the Time and Hosts tabs follow this selection.")

t_over, t_time, t_hosts, t_ml, t_bench = st.tabs(
    ["Overview and quality", "Traffic over time", "Hosts and graph", "ML results", "Benchmarks"])

# ---------------------------------------------------------------- Overview (MongoDB)
with t_over:
    if caps is not None and len(caps):
        total, mal = int(caps["inserted"].sum()), int(caps["malicious"].sum())
        c1, c2, c3, c4, c5 = st.columns(5)
        c1.metric("Captures", len(caps))
        c2.metric("Flows", f"{total:,}")
        c3.metric("Malicious share", f"{100 * mal / total:.1f}%")
        c4.metric("Rejected rows", int(caps["rejected_total"].sum()))
        c5.metric("Label case fixes", int(caps["label_case_fixed"].sum()))
        st.subheader("Malicious share per capture (%)")
        st.bar_chart(caps.set_index("capture")["malicious_pct"])
        st.caption("Class balance differs enormously between captures, which is why the ML evaluation "
                   "is done by capture. The honeypot captures are benign devices.")
        st.subheader("Provenance and quality report per capture")
        st.dataframe(caps, hide_index=True)

# ---------------------------------------------------------------- Time (Redis)
with t_time:
    if cid:
        freq_label = st.radio("Bucket size", ["1 minute", "5 minutes", "1 hour"], horizontal=True, index=1)
        freq = {"1 minute": "1min", "5 minutes": "5min", "1 hour": "1h"}[freq_label]
        ts = safe(lambda: dash_data.timeseries(redis_client(), cid, freq),
                  "Redis is not reachable or not loaded (run `make redis`).")
        if ts is not None:
            if ts.empty:
                st.info("No time series stored in Redis for this capture.")
            else:
                st.subheader(f"Flows per {freq_label}: {cid}")
                st.line_chart(ts[["benign", "malicious"]])
                st.subheader("Bytes per bucket")
                st.line_chart(ts[["bytes"]])
                st.caption("Source: pre-computed per-minute hashes in Redis, resampled here.")

# ---------------------------------------------------------------- Hosts (Redis + Neo4j)
with t_hosts:
    if cid:
        totals = safe(lambda: dash_data.graph_totals(graph()),
                      "Neo4j is not reachable or not loaded (run `make graph`).")
        if totals:
            g1, g2 = st.columns(2)
            g1.metric("Graph nodes (hosts, all captures)", f"{totals['nodes']:,}")
            g2.metric("Graph relationships", f"{totals['relationships']:,}")
        left, right = st.columns(2)
        with left:
            st.subheader("Top talkers (Redis)")
            tk = safe(lambda: dash_data.talkers(redis_client(), cid, 10), "Redis is not reachable.")
            if tk is not None and len(tk):
                st.bar_chart(tk.set_index("host")[["benign", "malicious"]])
                st.dataframe(tk, hide_index=True)
        with right:
            st.subheader("Highest out-degree hosts (Neo4j)")
            sc = safe(lambda: dash_data.graph_scanners(graph(), cid, 10), "Neo4j is not reachable.")
            if sc is not None and len(sc):
                st.bar_chart(sc.set_index("host")["out_degree"])
                st.dataframe(sc, hide_index=True)
                st.caption("Out-degree = distinct destinations contacted. High fan-out suggests scanning, "
                           "but not proof: a benign host in the Echo capture also reaches 120 destinations.")
        st.subheader("Most targeted destination ports of malicious flows (Redis)")
        mp = safe(lambda: dash_data.malicious_ports(redis_client(), cid, 10), "Redis is not reachable.")
        if mp is not None:
            if mp.empty:
                st.info("No malicious flows in this capture.")
            else:
                st.bar_chart(mp.set_index("port")["flows"])

# ---------------------------------------------------------------- ML
with t_ml:
    ml = safe(dash_data.load_ml, "Could not read benchmarks/ml_results.csv")
    if ml is None:
        st.info("No ML results yet. Run `make train`.")
    else:
        c1, c2, c3 = st.columns(3)
        protocol = c1.selectbox("Protocol", ["cross_capture", "temporal"])
        metric = c2.selectbox("Metric", ["f1", "recall", "precision", "fpr", "roc_auc", "pr_auc"])
        feats = c3.selectbox("Feature set", sorted(ml["features"].unique()))
        pv = dash_data.ml_pivot(ml, protocol, metric, feats)
        if pv.empty:
            st.info("Nothing to show for this selection (e.g. no malicious flows in the test part).")
        else:
            st.bar_chart(pv)
        st.caption("Cross-capture: train on other captures, test on an unseen one. Temporal: first 70% of every "
                   "capture for training, last 30% for testing (optimistic: neighbouring flows are near-copies). "
                   "Missing bars mean the metric is undefined (e.g. the model predicted no positives), "
                   "so compare F1 with the 'flag everything' F1 in the table below.")
        show = ["protocol", "fold", "features", "model", "base_rate", "baseline_f1", "precision", "recall",
                "f1", "fpr", "roc_auc", "pr_auc"]
        st.dataframe(ml[ml["protocol"] == protocol][show].round(3), hide_index=True)

# ---------------------------------------------------------------- Benchmarks
with t_bench:
    ms = dash_data.mongo_speedups()
    st.subheader("MongoDB: without vs with indexes")
    if ms is None:
        st.info("Run `make bench-mongo`.")
    else:
        st.dataframe(ms, hide_index=True)
        st.caption("Indexes help selective lookups; full-scan aggregations gain almost nothing.")
    gc = dash_data.graph_comparison()
    st.subheader("Neo4j vs MongoDB: hosts sharing destinations")
    if gc is None:
        st.info("Run `make bench-graph`.")
    else:
        st.dataframe(gc, hide_index=True)
        st.caption("An empty answer makes a case a weak test; the small case is a tie.")
    rc = dash_data.redis_comparison()
    st.subheader("Redis vs MongoDB (capture 3-1)")
    if rc is None:
        st.info("Run `make bench-redis`.")
    else:
        st.dataframe(rc, hide_index=True)
        st.caption("Redis is fast because the work was done in advance.")
