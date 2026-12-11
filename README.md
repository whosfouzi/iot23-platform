# IoT-23 Big Data Analytics Platform

End-to-end, reproducible pipeline for analysing IoT network flows from the **IoT-23** dataset:
raw Zeek logs -> validation/cleaning -> **MongoDB** (flows) -> **Neo4j** (host graph) ->
**Redis** (temporal counters & Streams replay) -> ML feature export and classification, with benchmarks and a Streamlit dashboard.

Author: Slimani Faouzi - Master 2 GL, Big Data Analytics project 2026-2027 (supervisor: C. Salmi)

## 1. Status

| Component | Status |
|---|---|
| Raw-log parser, cleaning, quality/provenance report | Done (unit tests in `tests/`) |
| MongoDB model, indexes, 9 queries, index benchmark | Done (all 23 captures) |
| Neo4j host graph, 4 Cypher queries, Mongo-vs-Neo4j comparison | Done |
| Redis counters / top talkers + validation + Redis-vs-Mongo benchmark | Done |
| Feature export (Parquet) and Random Forest / XGBoost evaluation | Done |
| Redis Streams replay (optional in the brief) | Done (`make replay`, live panel in the dashboard) |
| Dashboard (Streamlit) | Done (`make dashboard`) |

## 2. Architecture

```
data/raw/iot_23_datasets_small.tar.gz     (all 23 original Zeek logs, NOT the Kaggle CSVs)
  (or data/raw/captures/*.conn.log.labeled)
        |  src/ingest/zeek_parser.py + pipeline.py   stream, sample (Algorithm L), validate, clean
        v
     MongoDB  iot23.flows | iot23.captures (quality + provenance) | iot23.rejects
        |-----------------> Neo4j   (:Host)-[:COMMUNICATES_WITH]->(:Host)   src/graph/
        |-----------------> Redis   per-minute counters, top talkers, replay src/redis_layer/
        '-----------------> Parquet feature table -> Random Forest / XGBoost  src/ml/
```

| Store | Role | Why |
|---|---|---|
| MongoDB | System of record: one document per cleaned flow | Flexible documents, aggregation pipeline, indexes |
| Neo4j | Who talks to whom (aggregated edges) | Relationship / neighbourhood questions |
| Redis | Pre-computed counters, rankings, and live stream replay | Millisecond reads and sliding-window detection |

## 3. Requirements

- Docker Desktop, Python 3 with `venv`, `make` (macOS: `xcode-select --install`).
- macOS only, for XGBoost: `brew install libomp`.
- Tested on: Apple Silicon MacBook Air, 16 GB RAM, macOS, Python 3.15,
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
Live replay: `make replay` (or the Live replay tab of the dashboard) publishes a capture to a Redis Stream and raises sliding-window scan alerts, compared with the true labels.

Notes for reproduction:
- MongoDB is exposed on host port **27018** (container 27017) because a locally installed
  MongoDB may already own 27017 and silently receive the data instead.
- Neo4j credentials (`neo4j` / `iot23password`) are for local development only.
- `src/ingest/pipeline.py` automatically streams `data/raw/iot_23_datasets_small.tar.gz` when present (default `--max-flows 200000` per capture via deterministic Algorithm L reservoir sampling, keeping 100% of captures with <= 200,000 flows and full-file line/label provenance for all 23 captures). Pass `--max-flows 0` for unlimited ingestion or `--input data/raw/captures` for extracted files.
- After each load, verify against the container itself, e.g.
  `docker exec iot_mongo mongosh --quiet --eval 'db.getSiblingDB("iot23").flows.countDocuments({})'`.

## 5. Data and quality findings

All **23 of 23 captures** (20 malware, 3 benign honeypots) were streamed and profiled:
**325,309,946 raw flow lines** across the archive, with **2,802,765 cleaned flows** loaded into MongoDB
(10 captures <= 200,000 flows are 100% complete; the 13 larger captures are uniformly sampled at 200,000 flows each using Algorithm L with exact full-file counts saved in `iot23.captures`).

- **0 rows rejected** by the parser and validation rules; no duplicate flow IDs.
- **Label inconsistency:** the three honeypot captures write `benign` in lowercase (1,956 flows),
  other captures `Benign`. Normalised at ingestion and counted in each capture's quality report.
- **Missing values:** `duration`, `orig_bytes`, `resp_bytes` are missing for 62.16% of ingested flows
  (Zeek writes `-` when a connection got no response). Kept as missing + an explicit indicator for ML.
- **Private IPs are reused across captures** (e.g. 192.168.100.103 in captures 1-1 and 20-1), so graph
  nodes are keyed by `capture_id|ip`.
- **IPv6 and multicast addresses** (`fe80::...`, `224.0.0.251`, `ff02::fb`) appear in the honeypot captures.
- **Class balance varies wildly per capture:** 0% malicious in honeypots, < 1% in `20-1`/`21-1`/`42-1`, 20.8% in `35-1`, 53.5% in `1-1`, 69.4% in `43-1`, 91.7% in `34-1`, and > 97% in `3-1`, `17-1`, `33-1`, `36-1`, `39-1`, `48-1`, `49-1`, `52-1`, `60-1`, `7-1`, `9-1`.
- **Attack phases shift mid-capture:** e.g. `CTU-IoT-Malware-Capture-35-1` has < 0.04% malicious flows in its first 250k lines vs 20.9% overall — motivating uniform reservoir sampling over head truncation.

Details of every stored field are in [`docs/data_dictionary.md`](docs/data_dictionary.md).

## 6. Design decisions

- **Streaming archive ingestion + Algorithm L sampling.** Unpacking all 23 captures requires ~47 GB of disk and produces ~325M flows. Streaming `iot_23_datasets_small.tar.gz` directly with `--max-flows 200000` avoids disk exhaustion while preserving full-file SHA-256, raw line counts, and raw label distributions in `iot23.captures`.
- **Aggregated graph edges.** One `COMMUNICATES_WITH` edge per (capture, source, destination) with flow count,
  malicious count, bytes, protocols, up to 10 destination ports and first/last timestamp.
  Result: 2,379,784 nodes and 2,380,345 relationships (loaded in ~680 s).
- **Indexes are created after loading** (`make indexes`) so that queries can be benchmarked with and without them.
- **Re-runs are safe:** each capture is deleted and reloaded; Redis keys of a capture are replaced; the graph is rebuilt in bounded batches.
- **Provenance:** every capture stores file name, SHA-256, size, ingestion time, raw line counts, sampling metadata, reject reasons, null rates, label and protocol distributions, throughput.
- **ML never uses IPs, timestamps or capture IDs as features** (they identify the device and therefore the label).

## 7. Results

Hardware: see section 3. All timings are medians of 3 runs on a warm local machine.

### MongoDB, 2,802,765 flows (23 captures): without vs with indexes

| Query | No index | With index | Speed-up |
|---|---|---|---|
| Q1 attack share per capture | 2.332 s | 2.273 s | 1.0x |
| Q2 top talkers | 2.269 s | 2.204 s | 1.0x |
| Q3 protocol breakdown | 1.731 s | 1.829 s | 0.9x |
| Q4 top malicious ports | 1.803 s | 1.983 s | 0.9x |
| Q5 flows per minute (one capture) | 1.236 s | 0.215 s | 5.7x |
| Q6 scanner fan-out | 16.225 s | 16.307 s | 1.0x |
| Q7 malicious flows to port 23 | 0.925 s | 0.539 s | 1.7x |
| Q8 time window in one capture | 1.084 s | 0.001 s | 1084.2x |
| Q9 flows to one destination IP | 0.703 s | 0.005 s | 152.8x |

Indexes give massive speed-ups on selective lookups (Q8: 1084x, Q9: 153x) and single-capture time-series (Q5: 5.7x), while full-collection aggregations (Q1-Q4, Q6) still scan all documents.

### Neo4j vs MongoDB: "which hosts contacted the same destinations as host X?"

| Case | Answer size | Neo4j | MongoDB |
|---|---|---|---|
| Host in capture 3-1 (`192.168.2.5`) | 0 hosts | 0.024 s | 0.323 s |
| Host in capture 5-1 (`fe80::1060:27a7:f64c:dec9`) | 11 hosts | 0.002 s | 0.002 s |

Both databases returned identical answers. For a small neighbourhood an indexed MongoDB matches Neo4j;
Neo4j's advantage appears with large fan-out.

### Redis vs MongoDB (capture 3-1)

| Query | Redis | MongoDB | Speed-up |
|---|---|---|---|
| Top-10 talkers | 0.248 ms | 137.0 ms | 552x |
| Flows per minute | 23.864 ms | 234.1 ms | 10x |

Redis holds 26,225 keys in 9.95 MB after a 27.6 s backfill across all 23 captures, validated against MongoDB ingestion totals (`all captures validated: True`).

### Machine learning (Random Forest and XGBoost, all 23 captures)

Training uses up to 200,000 flows per training capture; test sets are complete; seed 42.
Cross-capture evaluation groups all 23 whole captures into 5 balanced folds (`fold_1`..`fold_5`, stratified by capture malicious rate); temporal evaluation trains on the first 70% of each capture and tests on the last 30%.

| Cross-capture fold | Features | RF F1 / AUC | XGB F1 / AUC | "Flag everything" F1 |
|---|---|---|---|---|
| `fold_1` (HP-7-1, 43-1, 8-1, 17-1, 36-1) | `flow` / `flow+graph` | 0.939 (0.809) / 0.939 (0.976) | 0.939 (0.809) / 0.934 (0.778) | 0.945 |
| `fold_2` (HP-4-1, 1-1, 34-1, 49-1, 39-1) | `flow` / `flow+graph` | 0.664 (0.557) / 0.725 (0.940) | 0.902 (0.837) / 0.970 (0.941) | 0.917 |
| `fold_3` (HP-5-1, 35-1, 3-1, 60-1, 52-1) | `flow` / `flow+graph` | 0.821 (0.557) / 0.839 (0.515) | 0.606 (0.406) / 0.826 (0.360) | 0.878 |
| `fold_4` (42-1, 44-1, 33-1, 48-1) | `flow` / `flow+graph` | 0.848 (0.624) / 0.991 (0.532) | 0.848 (0.564) / 0.991 (0.495) | 0.988 |
| `fold_5` (21-1, 20-1, 7-1, 9-1) | `flow` / `flow+graph` | 0.823 (0.942) / 0.823 (0.997) | 0.664 (0.989) / 0.886 (0.999) | 0.989 |

- **Cross-capture vs temporal:** temporal splits score ~0.99-1.00 F1 across almost every capture (because neighbouring flows are near-copies), whereas unseen-capture folds show realistic generalisation gaps and high FPR on unseen benign traffic in several folds.
- **Graph features (`flow+graph`):** improved F1 on `fold_2` (XGB `0.902 -> 0.970`), `fold_3` (`0.606 -> 0.826`), `fold_4` (`0.848 -> 0.991`), and `fold_5` (`0.664 -> 0.886`), though AUC still varies strongly by capture family.
- Full per-fold and per-capture results are in `benchmarks/ml_results.csv` and `benchmarks/ml_importance.csv`.

## 8. Limitations

Large captures (> 200k flows) are uniformly sampled at 200,000 flows per capture (2.80M of 325.3M raw flows) so all 23 captures fit in local Docker memory and RAM; single random seed; simple models with default-style settings; benchmarks on one machine; label assignment in IoT-23 was not independently verified.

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
