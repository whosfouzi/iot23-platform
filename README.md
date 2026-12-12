# IoT-23 Big Data Analytics Platform

End-to-end, reproducible pipeline for analysing IoT network flows from all **23 captures** of the **IoT-23** dataset:
raw Zeek logs -> validation/cleaning + full-stream exact aggregation -> **MongoDB** (stored flows + exact aggregate collections) ->
**Neo4j** (host graph) -> **Redis** (exact full-stream temporal counters & top talkers + Streams replay) ->
ML feature export and classification, with benchmarks and a Streamlit dashboard.

Author: Slimani Faouzi - Master 2 GL, Big Data Analytics project 2026-2027 (supervisor: C. Salmi)

## 1. Status

| Component | Status |
|---|---|
| Raw-log parser, cleaning, quality/provenance + representativeness report | Done (unit tests in `tests/`) |
| MongoDB model, exact aggregate collections, indexes, 9 queries, index benchmark | Done (all 23 captures: 10 full / 13 sampled) |
| Neo4j host graph, 4 Cypher queries, Mongo-vs-Neo4j comparison | Done (from MongoDB `flows`) |
| Redis exact full-stream counters / top talkers + validation + Redis-vs-Mongo benchmark | Done (all 325.3M source flows) |
| Feature export (Parquet) and Random Forest / XGBoost evaluation | Done (5 leave-capture-out folds across 23 captures) |
| Redis Streams replay (optional in the brief) | Done (`make replay`, restricted to 10 full captures in dashboard) |
| Dashboard (Streamlit) | Done (`make dashboard`, coverage badges + sample warnings) |

## 2. Architecture

```
data/raw/iot_23_datasets_small.tar.gz     (all 23 original Zeek logs, NOT the Kaggle CSVs)
        |  src/ingest/zeek_parser.py + pipeline.py
        |  single streaming pass over 325,309,946 raw lines:
        |    - exact full-file counts (labels, conn_states, per-minute, top talkers, mal ports)
        |    - 100% flows for <= 200k captures (10) | 200k Algorithm L sample (seed 42) for > 200k (13)
        v
     MongoDB  iot23.flows (2.80M stored) | iot23.captures | iot23.exact_{minutes,talkers,mal_ports} | iot23.rejects
        |-----------------> Neo4j   (:Host)-[:COMMUNICATES_WITH]->(:Host)   (from flows; sample-based for 13/23)
        |-----------------> Redis   exact per-minute counters, top talkers, mal ports (from exact_*; all 325.3M flows)
        |-----------------> Replay  Redis Streams on full captures (10/23 un-sampled captures)
        '-----------------> Parquet feature table (2.80M rows) -> Random Forest / XGBoost  src/ml/
```

| Store | Scope & Role | Why |
|---|---|---|
| MongoDB | System of record: **2,802,765** stored flows (10 full, 13 sampled at 200k) + exact full-stream aggregate collections (`exact_*`) + `captures` provenance | Flexible documents, aggregation pipeline, indexes |
| Neo4j | Host communication graph built from `iot23.flows` (complete for 10 full captures; **from 200k sample** for the 13 sampled captures) | Relationship / neighbourhood questions |
| Redis | Pre-computed **exact full-stream** counters & rankings across all **325,309,946** source flows, plus live stream replay on full captures | Millisecond reads and sliding-window detection |

## 3. Requirements

- Docker Desktop, Python 3 with `venv`, `make` (macOS: `xcode-select --install`).
- macOS only, for XGBoost: `brew install libomp`.
- Tested on: Apple Silicon MacBook Air, 16 GB RAM (Docker VM 3.825 GiB), macOS, Python 3.15,
  images `mongo:7`, `neo4j:5`, `redis:7`.

## 4. Setup and run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

# 1) data (light version of IoT-23, labeled flows only, ~8.7 GB download, 47 GB uncompressed)
mkdir -p data/raw && cd data/raw
curl -L -C - -O https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/iot_23_datasets_small.tar.gz
cd ../..

# 2) pipeline (streams all 23 captures directly from the .tar.gz archive; no 47 GB unpack needed)
make all          # = up ingest indexes graph redis features train
make test         # unit tests
make dashboard    # launch Streamlit UI
```

Individual stages: `make up | ingest | indexes | graph | redis | features | train | replay | dashboard`.
Benchmarks: `make bench-mongo | bench-graph | bench-redis` (results in `benchmarks/`).
Live replay: `make replay` (or the Live replay tab of the dashboard, restricted to the 10 fully loaded captures) publishes flows to a Redis Stream and raises sliding-window scan alerts, compared with exact labels.

Notes for reproduction:
- MongoDB is exposed on host port **27018** (container 27017) because a locally installed
  MongoDB may already own 27017 and silently receive the data instead.
- Neo4j credentials (`neo4j` / `iot23password`) are for local development only.
- `src/ingest/pipeline.py` automatically streams `data/raw/iot_23_datasets_small.tar.gz` when present with `--max-flows 200000 --seed 42`. Pass `--max-flows 0` for unlimited ingestion (requires sufficient RAM/disk) or `--input data/raw/captures` for extracted files.
- After each load, verify against the container itself, e.g.
  `docker exec iot_mongo mongosh --quiet --eval 'db.getSiblingDB("iot23").flows.countDocuments({})'`.

## 5. Sampling rule, 13/10 split, and representativeness

All **23 captures** (20 malware, 3 benign honeypots) are streamed once directly from `iot_23_datasets_small.tar.gz`, totaling **325,309,946 raw flow lines**:

- **Sampling rule (`--max-flows 200000 --seed 42`):** Captures with `<= 200,000` flows are stored in full; captures exceeding `200,000` flows are uniformly sampled to `200,000` flows via **Algorithm L reservoir sampling**.
- **13 / 10 split:**
  - **10 full captures (100% stored in MongoDB `flows`):** `Honeypot-4-1` (452), `Honeypot-5-1` (1,374), `Honeypot-7-1` (130), `20-1` (3,209), `21-1` (3,286), `3-1` (156,103), `34-1` (23,145), `42-1` (4,426), `44-1` (237), `8-1` (10,403).
  - **13 sampled captures (200,000 flows each in `flows`):** `1-1` (19.83% of 1,008,748), `7-1` (1.75% of 11,454,714), `9-1` (3.14% of 6,378,293), `17-1` (0.37% of 54,659,855), `33-1` (0.37% of 54,454,591), `35-1` (1.91% of 10,447,787), `36-1` (1.47% of 13,645,098), `39-1` (0.27% of 73,568,981), `43-1` (0.30% of 67,321,809), `48-1` (5.89% of 3,394,338), `49-1` (3.70% of 5,410,561), `52-1` (1.01% of 19,781,378), `60-1` (5.58% of 3,581,028).
- **What stays exact vs what is sampled:**
  - **Exact full-stream (325,309,946 flows):** `captures.source_flows`, `captures.source_labels`, `captures.source_conn_states`, `exact_minutes`, `exact_talkers`, `exact_mal_ports`, all Redis time series / top-talker / malicious-port queries, and the dashboard Overview `source_malicious_pct` and `conn_state` heatmap.
  - **Sample-based for the 13 sampled captures (2,802,765 stored flows total):** MongoDB `flows` documents, MongoDB `Q1`-`Q9` queries, Neo4j host nodes/edges and host in/out-degrees, Parquet ML training/test rows and graph degrees. **Live replay** in the dashboard is restricted to the 10 full captures.
- **Representativeness check (`source_labels` vs `labels`):** Uniform Algorithm L preserves class balance tightly on all 13 sampled captures — e.g. `1-1` (53.48% source vs 53.51% sample, +0.03 pp), `35-1` (20.92% vs 20.78%, -0.14 pp), `43-1` (69.44% vs 69.35%, -0.09 pp), `33-1` (97.46% vs 97.44%, -0.02 pp), `7-1` (99.34% vs 99.34%, 0.00 pp), `39-1` (99.99% vs 99.99%, 0.00 pp).

### Additional data & quality findings

- **0 rows rejected** by the parser and validation rules across the stored/streamed captures; no duplicate flow IDs.
- **Label inconsistency:** the three honeypot captures write `benign` in lowercase (1,956 flows),
  other captures `Benign`. Normalised at ingestion and counted in each capture's quality report.
- **Missing values:** `duration`, `orig_bytes`, `resp_bytes` are missing for **62.16%** of stored flows
  (Zeek writes `-` when a connection got no response). Kept as missing + an explicit `payload_unknown` indicator for ML.
- **Private IPs are reused across captures** (e.g. `192.168.100.103` in captures `1-1` and `20-1`), so graph
  nodes are keyed by `capture_id|ip`.
- **IPv6 and multicast addresses** (`fe80::...`, `224.0.0.251`, `ff02::fb`) appear in the honeypot captures.
- **Class balance varies wildly per capture:** 0% malicious in honeypots, < 1% in `20-1`/`21-1`/`42-1`, 10.97% in `44-1`, 20.92% in `35-1`, 53.48% in `1-1`, 69.44% in `43-1`, 79.03% in `8-1`, 91.69% in `34-1`, and > 97% in `3-1`, `7-1`, `9-1`, `17-1`, `33-1`, `36-1`, `39-1`, `48-1`, `49-1`, `52-1`, `60-1`.
- **Attack phases shift mid-capture:** e.g. `CTU-IoT-Malware-Capture-35-1` has < 0.04% malicious flows in its first 250k lines vs 20.92% overall — motivating uniform reservoir sampling over head truncation.

Details of every stored field are in [`docs/data_dictionary.md`](docs/data_dictionary.md).

## 6. Design decisions

- **Single-pass streaming + Algorithm L sampling + exact aggregates.** Unpacking all 23 captures requires ~47 GB of disk and produces ~325.3M flows. Streaming `iot_23_datasets_small.tar.gz` once computes exact full-stream time series, host rankings, port rankings, label counts, and `conn_state` breakdowns while retaining at most `200,000` flows per capture (`seed=42`) in MongoDB `flows`.
- **Aggregated graph edges.** One `COMMUNICATES_WITH` edge per (capture, source, destination) from `iot23.flows` with flow count, malicious count, bytes, protocols, up to 10 destination ports and first/last timestamp.
  Result: **2,379,784 nodes** and **2,380,345 relationships** (loaded in **256.4 s**). Graph degrees for the 13 sampled captures reflect the 200k sample.
- **Indexes are created after loading** (`make indexes`) so queries can be benchmarked with and without them.
- **Re-runs are safe:** each capture (`flows`, `rejects`, `exact_*`) is replaced; Redis keys per capture are replaced; Neo4j is reset in bounded 10,000-element batches.
- **Provenance:** every capture stores file name, full-stream SHA-256, size, ingestion time, `source_flows`, `inserted`, `sampled`, `sampling_fraction`, `sample_seed`, `source_labels`, `source_conn_states`, reject reasons, null rates, label/protocol distributions, throughput.
- **ML never uses IPs, timestamps or capture IDs as features** (they identify the device and therefore leak the label).

## 7. Results

Hardware: see section 3. All database timings are medians of 3 runs on a warm local machine (50 runs for Redis lookups).

### MongoDB, 2,802,765 stored flows (10 full captures + 200k samples for 13 captures): without vs with indexes

| Query | No index | With index | Speed-up |
|---|---|---|---|
| Q1 attack share per capture | 2.517 s | 2.314 s | 1.1x |
| Q2 top talkers | 2.205 s | 2.188 s | 1.0x |
| Q3 protocol breakdown | 1.686 s | 1.705 s | 1.0x |
| Q4 top malicious ports | 1.759 s | 1.782 s | 1.0x |
| Q5 flows per minute (capture `3-1`, full) | 1.219 s | 0.194 s | 6.3x |
| Q6 scanner fan-out | 15.348 s | 15.479 s | 1.0x |
| Q7 malicious flows to port 23 | 0.918 s | 0.510 s | 1.8x |
| Q8 time window in one capture | 1.125 s | 0.001 s | 937.5x |
| Q9 flows to one destination IP | 0.713 s | 0.005 s | 139.8x |

Indexes give massive speed-ups on selective lookups (Q8: 937.5x, Q9: 139.8x) and single-capture time-series (Q5: 6.3x), while full-collection aggregations (Q1-Q4, Q6) still scan all stored documents.

### Neo4j vs MongoDB: "which hosts contacted the same destinations as host X?"

| Query / Case | Answer / Scope | Neo4j | MongoDB |
|---|---|---|---|
| G1 top scanners across 23 captures | From `flows` (sample for 13/23) | 2.569 s | — |
| G2 hosts per capture | From `flows` (sample for 13/23) | 2.031 s | — |
| G3 shared destination targets (`COUNT {}`) | From `flows` (sample for 13/23) | 0.290 s | — |
| G4 Capture `3-1` (`192.168.2.5`, full) | 0 hosts (identical=True) | 0.043 s | 0.673 s |
| G4 Capture `5-1` (`fe80::1060:27a7:f64c:dec9`, full) | 11 hosts (identical=True) | 0.003 s | 0.002 s |

Both databases returned identical G4 answers. For a small neighbourhood an indexed MongoDB matches Neo4j;
Neo4j avoids distinct-then-`$in` round trips on high fan-out hosts (15.8x faster on `192.168.2.5`).

### Redis (exact full-stream counters) vs MongoDB (capture `3-1`, full capture)

| Query | Redis | MongoDB | Speed-up |
|---|---|---|---|
| Top-10 talkers | 0.449 ms | 148.1 ms | 330x |
| Flows per minute | 22.162 ms | 201.3 ms | 9x |

Redis holds **28,183 keys** in **21.58 MB** after a **21.3 s** backfill from `exact_minutes`, `exact_talkers`, and `exact_mal_ports` across all **325,309,946 source flows**, validated against exact source totals (`all captures validated: True`). Global exact top talker: `CTU-IoT-Malware-Capture-39-1|192.168.1.194` with **73,567,464** flows (`73,568,981` capture flows).

### Machine learning (Random Forest and XGBoost, all 23 captures)

Feature table: **2,802,765 rows** (`2,460,506` malicious, `87.8%`), `24` columns (`10` full captures + `200,000`-flow uniform samples for `13` captures). Training uses up to `200,000` flows per training capture; test folds contain all stored rows of the held-out captures; `seed=42`. Graph features (`flow+graph`) use Neo4j host degrees (from sample for the 13 sampled captures).
Cross-capture evaluation groups all 23 whole captures into 5 snake-balanced folds (`fold_1`..`fold_5`, sorted by malicious rate); temporal evaluation trains on the first 70% of each capture and tests on the last 30%.

| Cross-capture fold | Features (`flow` / `flow+graph`) | RF F1 (AUC) | XGB F1 (AUC) | "Flag everything" F1 |
|---|---|---|---|---|
| `fold_1` (HP-7-1, 43-1, 8-1, 17-1, 36-1) | `flow` / `flow+graph` | 0.939 (0.809) / 0.939 (0.976) | 0.939 (0.809) / 0.934 (0.778) | 0.945 |
| `fold_2` (HP-4-1, 1-1, 34-1, 49-1, 39-1) | `flow` / `flow+graph` | 0.664 (0.557) / 0.725 (0.940) | 0.902 (0.837) / 0.970 (0.941) | 0.917 |
| `fold_3` (HP-5-1, 35-1, 3-1, 60-1, 52-1) | `flow` / `flow+graph` | 0.821 (0.557) / 0.839 (0.515) | 0.606 (0.406) / 0.826 (0.360) | 0.878 |
| `fold_4` (42-1, 44-1, 33-1, 48-1) | `flow` / `flow+graph` | 0.848 (0.624) / 0.991 (0.532) | 0.848 (0.564) / 0.991 (0.495) | 0.988 |
| `fold_5` (21-1, 20-1, 7-1, 9-1) | `flow` / `flow+graph` | 0.823 (0.942) / 0.823 (0.997) | 0.664 (0.989) / 0.886 (0.999) | 0.989 |

- **Mean across 5 cross-capture folds:** RF `F1 0.819 -> 0.863` (`AUC 0.698 -> 0.792`), XGB `F1 0.792 -> 0.921` (`AUC 0.721 -> 0.715`) when adding graph degrees (`flow` vs `flow+graph`), with mean FPR `0.533-0.547` driven by unseen benign capture families (`fold_1`, `fold_3`, `fold_4`).
- **Cross-capture vs temporal:** temporal splits score **1.000 median F1 / 0.000 median FPR** across captures with positives (because neighbouring flows are near-copies), whereas unseen-capture folds expose generalisation limits on unseen benign traffic.
- Full per-fold and per-capture results are in `benchmarks/ml_results.csv` and `benchmarks/ml_importance.csv`.

## 8. Limitations

The 13 captures exceeding 200,000 flows are uniformly sampled at 200,000 flows per capture (2.80M stored of 325.3M source flows) so MongoDB, Neo4j, and Parquet fit in local Docker memory (3.825 GiB VM) and laptop RAM; exact full-stream counts remain available in MongoDB `captures` / `exact_*` and Redis. Single random seed (`42`); simple models with default-style settings; benchmarks on one machine; label assignment in IoT-23 was not independently verified.

## 9. Repository layout

```
docker-compose.yml   Makefile   requirements*.txt   pytest.ini
src/ingest/   zeek_parser.py, pipeline.py        src/mongo/   indexes.py, queries.py, benchmark.py
src/graph/    load_graph.py, graph_queries.py    src/redis_layer/  backfill.py, redis_queries.py, replay.py
src/ml/       export_features.py, train.py       src/dashboard/    app.py, dash_data.py
tests/        unit tests (parser, cleaning, ml, replay, dashboard)
benchmarks/   results (JSON/CSV)                 docs/        data_dictionary.md
data/         raw logs and features (not committed)
```
(Folders are named `graph` and `redis_layer`, not `neo4j` / `redis`, to avoid shadowing the Python libraries.)
