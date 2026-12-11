"""Streamlit dashboard: MongoDB (quality), Redis (time series, rankings, live replay), Neo4j (graph),
ML results and benchmarks.

    make dashboard      # or: streamlit run src/dashboard/app.py
"""
import subprocess
import sys
from pathlib import Path

import altair as alt
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dash_data  # noqa: E402

st.set_page_config(page_title="IoT-23 analytics", layout="wide")
REPLAY_PY = dash_data.ROOT / "src" / "redis_layer" / "replay.py"


@st.cache_resource
def db():
    return dash_data.get_db()


@st.cache_resource
def redis_client():
    return dash_data.get_redis()


@st.cache_resource
def graph():
    return dash_data.get_neo4j()


@st.cache_data(ttl=3600, show_spinner="Aggregating connection states in MongoDB ...")
def cached_conn_states():
    return dash_data.conn_state_matrix(db())


def safe(fn, hint):
    """Run a data call; on failure show a message for this panel only."""
    try:
        return fn()
    except Exception as e:  # one database being down must not break the whole page
        st.error(f"{hint}  ({type(e).__name__}: {str(e)[:150]})")
        return None


st.title("IoT-23 communications analytics")
st.caption("MongoDB: cleaned flows and quality | Redis: time series, rankings, live replay | "
           "Neo4j: host communication graph")

caps = safe(lambda: dash_data.load_captures(db()), "MongoDB is not reachable. Is `docker compose up -d` running?")
ids = list(caps["capture"]) if caps is not None and len(caps) else []

with st.sidebar:
    st.header("Capture")
    default = ids.index("CTU-IoT-Malware-Capture-3-1") if "CTU-IoT-Malware-Capture-3-1" in ids else 0
    cid = st.selectbox("Capture", ids, index=default, format_func=lambda c: f"{c}  ({dash_data.capture_label(c)})") \
        if ids else None
    st.caption("The quality, time, hosts and live-replay panels follow this selection.")

t_over, t_time, t_hosts, t_live, t_ml, t_bench = st.tabs(
    ["Overview and quality", "Traffic over time", "Hosts and graph", "Live replay", "ML results", "Benchmarks"])

# ================================================================ Overview (MongoDB)
with t_over:
    if caps is not None and len(caps):
        total, raw_total = int(caps["inserted"].sum()), int(caps["raw_flows"].sum())
        mal = int(caps["malicious"].sum())
        c1, c2, c3, c4, c5, c6 = st.columns(6)
        c1.metric("Captures", len(caps))
        c2.metric("Raw flows (archive)", f"{raw_total:,}")
        c3.metric("Ingested flows", f"{total:,}")
        c4.metric("Malicious share", f"{100 * mal / total:.1f}%")
        c5.metric("Rejected rows", int(caps["rejected_total"].sum()))
        c6.metric("Label case fixes", int(caps["label_case_fixed"].sum()))
        st.subheader("Malicious share per capture (%)")
        st.bar_chart(caps.set_index("name")["malicious_pct"])
        st.caption("Class balance differs enormously across all 23 captures, which is why the ML evaluation "
                   "groups whole captures into held-out folds. The 3 honeypot captures are benign devices.")
        st.subheader("Provenance and quality report per capture")
        st.dataframe(caps, hide_index=True)

        if cid:
            st.divider()
            st.subheader(f"Data quality of the selected capture: {dash_data.capture_label(cid)}")
            qd = safe(lambda: dash_data.quality_detail(db(), cid), "Could not read the quality report.")
            if qd:
                k1, k2, k3 = st.columns(3)
                k1.metric("Raw lines -> ingested", f"{qd['inserted']:,} / {qd['lines_seen']:,}")
                k2.metric("Sampling", f"Algorithm L ({qd['sample_rate']:.2%})" if qd["sampled"] else "Full (100%)")
                k3.metric("Rejected / case fixed", f"{qd['rejected_total']} / {qd['label_case_fixed']}")
                if qd["sampled"] and qd["source_labels"]:
                    st.caption(f"Full-file raw label totals: {qd['source_labels']}")
                if qd["reject_reasons"]:
                    st.dataframe([{"reason": k, "rows": v} for k, v in qd["reject_reasons"].items()], hide_index=True)
                else:
                    st.success("No row was rejected by the validation rules (parse, label, port, timestamp, "
                               "negative values, duplicate uid).")
                left, right = st.columns(2)
                with left:
                    st.markdown("**Missing values per field (%)**")
                    if len(qd["missing"]):
                        st.bar_chart(qd["missing"].set_index("field")["missing_pct"])
                    st.caption("Fields not listed are complete. Zeek writes '-' for duration and bytes when a "
                               "connection got no response; tunnel_parents and local_* are almost always unset.")
                with right:
                    st.markdown("**Protocols (flows)**")
                    st.bar_chart(qd["protocols"].set_index("protocol")["flows"])
                st.markdown("**Detailed labels (flows)**")
                st.bar_chart(qd["detailed"].set_index("detailed_label")["flows"])

        st.divider()
        st.subheader("Connection state versus label: the same state means different things per capture")
        cs = safe(cached_conn_states, "Could not aggregate connection states.")
        if cs is not None and len(cs):
            min_flows = st.slider("Hide cells with fewer flows than", 0, 2000, 200, step=50)
            d = cs[cs["flows"] >= min_flows].copy()
            d["label"] = d["malicious_pct"].round(0).astype(int).astype(str) + " %"
            cap_order = [dash_data.capture_label(c) for c in ids]
            state_order = d.groupby("conn_state")["flows"].sum().sort_values(ascending=False).index.tolist()
            base = alt.Chart(d).encode(
                x=alt.X("capture_name:N", title=None, sort=cap_order, axis=alt.Axis(labelAngle=-40)),
                y=alt.Y("conn_state:N", title="Connection state", sort=state_order))
            heat = base.mark_rect().encode(
                color=alt.Color("malicious_pct:Q", title="% malicious",
                                scale=alt.Scale(domain=[0, 50, 100], range=["#2e7d32", "#f9e79f", "#c0392b"])),
                tooltip=["capture_name", "conn_state", "flows", "malicious_pct"])
            text = base.mark_text(fontSize=10).encode(text="label:N")
            st.altair_chart((heat + text).properties(height=max(240, 32 * len(state_order))), width="stretch")
            st.caption("Connection states vary sharply across captures (e.g. OTH is 0% malicious in 1-1 and 3-1 but "
                       "100% in 34-1; SF is 89% malicious in 3-1 and 0% in 34-1). Models must generalize across captures.")

# ================================================================ Time (Redis)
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

# ================================================================ Hosts (Redis + Neo4j)
with t_hosts:
    if cid:
        totals = safe(lambda: dash_data.graph_totals(graph()), "Neo4j is not reachable or not loaded (run `make graph`).")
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
        sc = None
        with right:
            st.subheader("Highest out-degree hosts (Neo4j)")
            sc = safe(lambda: dash_data.graph_scanners(graph(), cid, 10), "Neo4j is not reachable.")
            if sc is not None and len(sc):
                st.bar_chart(sc.set_index("host")["out_degree"])
                st.dataframe(sc, hide_index=True)
                st.caption("Out-degree = distinct destinations contacted. High fan-out suggests scanning, "
                           "but not proof: the Amazon Echo (capture 5-1) reaches 120 destinations with no malicious flow.")
        st.subheader("Most targeted destination ports of malicious flows (Redis)")
        mp = safe(lambda: dash_data.malicious_ports(redis_client(), cid, 10), "Redis is not reachable.")
        if mp is not None:
            if mp.empty:
                st.info("No malicious flows in this capture.")
            else:
                st.bar_chart(mp.set_index("port")["flows"])

        st.divider()
        st.subheader("Neighbourhood graph (Neo4j)")
        if sc is not None and len(sc):
            gc1, gc2 = st.columns([2, 1])
            host = gc1.selectbox("Host to draw", list(sc["host"]))
            n_nb = gc2.slider("Neighbours (top by flows)", 5, 40, 15)
            nb = safe(lambda: dash_data.graph_neighbourhood(graph(), cid, host, n_nb), "Could not query the graph.")
            if nb is not None and len(nb):
                st.graphviz_chart(dash_data.to_dot(nb, host))
                st.caption("Dark box = selected host. Arrows go from source to destination; thicker = more flows; "
                           "red = at least one malicious flow on that edge.")
            elif nb is not None:
                st.info("This host has no neighbours in the graph.")

# ================================================================ Live replay (Redis Streams)
with t_live:
    st.subheader("Live replay through a Redis Stream")
    st.write("The capture's flows are read from MongoDB in time order and published to a Redis Stream at an "
             "accelerated speed. A consumer group reads the stream, updates live counters and keeps, for each source "
             "host, the destinations seen in the last window. A host reaching the threshold of distinct destinations "
             "raises an alert, which is then compared with the true labels.")
    if cid:
        proc = st.session_state.get("replay_proc")
        running = proc is not None and proc.poll() is None
        p1, p2, p3, p4 = st.columns(4)
        speed = p1.select_slider("Speed (x real time)", [50, 100, 200, 400, 600, 1000, 2000, 5000], value=600)
        limit = p2.select_slider("Events", [2000, 5000, 10000, 20000, 40000, 60000], value=20000)
        window = p3.select_slider("Window (capture s)", [15, 30, 60, 120, 300], value=60)
        threshold = p4.slider("Alert threshold (distinct destinations)", 5, 100, 30)
        b1, b2, _ = st.columns([1, 1, 4])
        if b1.button("Start replay", disabled=running, type="primary"):
            cmd = [sys.executable, str(REPLAY_PY), "--capture", cid, "--speed", str(speed), "--limit", str(limit),
                   "--window", str(window), "--threshold", str(threshold)]
            st.session_state["replay_proc"] = subprocess.Popen(
                cmd, cwd=str(dash_data.ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            st.rerun()
        if b2.button("Stop", disabled=not running):
            proc.terminate()
            safe(lambda: redis_client().hset(dash_data.rp.k_stats(cid), "state", "stopped"), "Redis is not reachable.")
            st.rerun()
        if proc is not None and not running and proc.returncode not in (0, None, -15):
            st.error("The replay process failed: " + (proc.stderr.read() or "")[-400:])

        def live_view(capture):
            stt = safe(lambda: dash_data.live_state(redis_client(), capture), "Redis is not reachable.")
            if stt is None:
                return
            stats = stt["stats"]
            if not stats:
                st.info("No replay has been run for this capture yet. Press Start replay.")
                return
            processed, total = int(stats.get("processed", 0)), max(int(stats.get("total", 1)), 1)
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("State", stats.get("state", "?"))
            m2.metric("Events processed", f"{processed:,} / {total:,}")
            m3.metric("Alerts", len(stt["alerts"]))
            hits = int(stt["alerts"]["confirmed_by_labels"].sum()) if len(stt["alerts"]) else 0
            m4.metric("Alerts confirmed by labels", f"{hits} / {len(stt['alerts'])}")
            st.progress(min(processed / total, 1.0))
            if not stt["series"].empty:
                st.markdown("**Flows per minute, as they arrive**")
                st.line_chart(stt["series"][["benign", "malicious"]])
            if len(stt["alerts"]):
                st.markdown("**Alerts raised by the sliding window**")
                st.dataframe(stt["alerts"], hide_index=True)
                st.caption("confirmed_by_labels = the host sent at least one flow labelled malicious in the dataset "
                           "(taken from the Redis ranking loaded by `make redis`).")
            elif stats.get("state") == "finished":
                st.info("The replay finished without any alert: try a lower threshold or a longer window.")

        runner = st.fragment(run_every=2)(live_view) if hasattr(st, "fragment") else live_view
        runner(cid)

# ================================================================ ML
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
        st.caption("Cross-capture: 5 balanced whole-capture folds across all 23 captures (train on 4 folds, test on "
                   "the held-out captures). Temporal: first 70% of every capture for training, last 30% for testing "
                   "(optimistic: neighbouring flows are near-copies). Missing bars mean the metric is undefined.")
        show = ["protocol", "fold", "features", "model", "base_rate", "baseline_f1", "precision", "recall",
                "f1", "fpr", "roc_auc", "pr_auc"]
        st.dataframe(ml[ml["protocol"] == protocol][show].round(3), hide_index=True)

        st.divider()
        st.subheader("Which features do the models rely on?")
        imp = safe(dash_data.load_importance, "Could not read benchmarks/ml_importance.csv")
        if imp is not None:
            i1, i2, i3, i4 = st.columns(4)
            ip_ = i1.selectbox("Protocol ", sorted(imp["protocol"].unique()), key="imp_protocol")
            folds = sorted(imp[imp["protocol"] == ip_]["fold"].unique())
            if_ = i2.selectbox("Test fold", folds, key="imp_fold")
            im_ = i3.selectbox("Model", sorted(imp["model"].unique()), key="imp_model")
            ifs = i4.selectbox("Feature set ", sorted(imp["features"].unique()), key="imp_feats")
            top = dash_data.importance_top(imp, ip_, if_, im_, ifs)
            if len(top):
                st.bar_chart(top.set_index("feature")["importance"])
            st.caption("A single feature carrying most of the importance (here usually the protocol) is a sign the "
                       "model learned a shortcut that may not transfer to a new capture.")
        elif imp is None:
            st.info("Run `make train` to produce feature importances.")

# ================================================================ Benchmarks
with t_bench:
    ms = dash_data.mongo_speedups()
    m_meta = dash_data.load_json("mongo_with_index.json")
    n_flows_txt = f" ({m_meta['n_flows']:,} flows)" if m_meta and "n_flows" in m_meta else ""
    st.subheader(f"MongoDB: without vs with indexes{n_flows_txt}")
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
