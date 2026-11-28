# IoT-23 Big Data Analytics Platform

End-to-end, reproducible pipeline for analysing IoT network flows from the **IoT-23** dataset:
raw Zeek logs -> validation/cleaning -> **MongoDB** (flows) -> **Neo4j** (host graph) ->
**Redis** (temporal counters) -> ML feature export and classification, with benchmarks.

Author: [your name] - Master 2 GL, Big Data Analytics project 2026-2027 (supervisor: C. Salmi)

## 1. Status

| Component | Status |
|---|---|
| Raw-log parser, cleaning, quality/provenance report | Done (29 unit tests) |
| MongoDB model, indexes, 9 queries, index benchmark | Done |
| Neo4j host graph, 4 Cypher queries, Mongo-vs-Neo4j comparison | Done |
| Redis counters / top talkers + validation + Redis-vs-Mongo benchmark | Done |
| Feature export (Parquet) and Random Forest / XGBoost evaluation | Done |
| Redis Streams replay (optional in the brief) | Not implemented |
| Dashboard | Not implemented yet |

## 2. Architecture

```
data/raw/captures/*.conn.log.labeled      (original Zeek logs, NOT the Kaggle CSVs)
        |  src/ingest/zeek_parser.py + pipeline.py   parse, validate, clean, provenance
        v
     MongoDB  iot23.flows | iot23.captures (quality + provenance) | iot23.rejects
        |-----------------> Neo4j   (:Host)-[:COMMUNICATES_WITH]->(:Host)   src/graph/
        |-----------------> Redis   per-minute counters, top talkers        src/redis_layer/
        '-----------------> Parquet feature table -> Random Forest / XGBoost  src/ml/
```

| Store | Role | Why |
|---|---|---|
| MongoDB | System of record: one document per cleaned flow | Flexible documents, aggregation pipeline, indexes |
| Neo4j | Who talks to whom (aggregated edges) | Relationship / neighbourhood questions |
| Redis | Pre-computed counters and rankings | Millisecond reads for dashboards |

## 3. Requirements

- Docker Desktop, Python 3 with `venv`, `make` (macOS: `xcode-select --install`).
- macOS only, for XGBoost: `brew install libomp`.
- Tested on: Apple Silicon MacBook Air, 16 GB RAM, macOS, Python 3.15,
  images `mongo:7`, `neo4j:5`, `redis:7`.

## 4. Setup and run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

# 1) data (light version of IoT-23, labeled flows only, ~8.7 GB download)
mkdir -p data/raw && cd data/raw
curl -L -C - -O https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/iot_23_datasets_small.tar.gz
B=opt/Malware-Project/BigDataset/IoTScenarios
tar -xzf iot_23_datasets_small.tar.gz \
  $B/CTU-IoT-Malware-Capture-1-1/bro/conn.log.labeled  $B/CTU-IoT-Malware-Capture-3-1/bro/conn.log.labeled \
  $B/CTU-IoT-Malware-Capture-34-1/bro/conn.log.labeled $B/CTU-IoT-Malware-Capture-20-1/bro/conn.log.labeled \
  $B/CTU-Honeypot-Capture-4-1/bro/conn.log.labeled     $B/CTU-Honeypot-Capture-5-1/bro/conn.log.labeled \
  $B/CTU-Honeypot-Capture-7-1/Somfy-01/bro/conn.log.labeled
mkdir -p captures
for c in CTU-IoT-Malware-Capture-1-1 CTU-IoT-Malware-Capture-3-1 CTU-IoT-Malware-Capture-34-1 \
         CTU-IoT-Malware-Capture-20-1 CTU-Honeypot-Capture-4-1 CTU-Honeypot-Capture-5-1; do
  cp $B/$c/bro/conn.log.labeled captures/$c.conn.log.labeled; done
cp $B/CTU-Honeypot-Capture-7-1/Somfy-01/bro/conn.log.labeled captures/CTU-Honeypot-Capture-7-1.conn.log.labeled
cd ../..

# 2) pipeline
make all          # = up ingest indexes graph redis features train
make test         # unit tests
```

Individual stages: `make up | ingest | indexes | graph | redis | features | train`.
Benchmarks: `make bench-mongo | bench-graph | bench-redis` (results in `benchmarks/`).

Notes for reproduction:
- MongoDB is exposed on host port **27018** (container 27017) because a locally installed
  MongoDB may already own 27017 and silently receive the data instead.
- Neo4j credentials (`neo4j` / `iot23password`) are for local development only.
- After each load, verify against the container itself, e.g.
  `docker exec iot_mongo mongosh --quiet --eval 'db.getSiblingDB("iot23").flows.countDocuments({})'`.

## 5. Data and quality findings

7 of the 23 captures were used (4 malware, 3 benign honeypots): **1,193,161 flows**
(the largest captures, e.g. 17-1 and 60-1, were left out to keep runs short).

- **0 rows rejected** by the parser and validation rules; no duplicate flow IDs.
- **Label inconsistency:** the three honeypot captures write `benign` in lowercase (1,956 flows),
  other captures `Benign`. Normalised at ingestion and counted in each capture's quality report.
- **Missing values:** `duration`, `orig_bytes`, `resp_bytes` are missing for 74.5% of flows
  (Zeek writes `-` when a connection got no response). Kept as missing + an explicit indicator for ML.
- **Private IPs are reused across captures** (e.g. 192.168.100.103 in captures 1-1 and 20-1), so graph
  nodes are keyed by `capture_id|ip`.
- **IPv6 and multicast addresses** (`fe80::...`, `224.0.0.251`, `ff02::fb`) appear in the honeypot captures.
- **Class balance varies wildly per capture:** 53% malicious (1-1), 97% (3-1), 92% (34-1), 0.5% (20-1), 0% (honeypots).
- **The same connection state means different things in different captures** (share of malicious flows):
  `OTH` 0% in 1-1 and 3-1 but 100% in 34-1; `S0` 54% / 100% / 83% (1-1 / 3-1 / 34-1); `SF` 52% / 89% / 0%.
  How IoT-23 assigns labels was not verified; this is an observation about the data.

Details of every stored field are in [`docs/data_dictionary.md`](docs/data_dictionary.md).

## 6. Design decisions

- **Aggregated graph edges.** One `COMMUNICATES_WITH` edge per (capture, source, destination) with flow count,
  malicious count, bytes, protocols, up to 10 destination ports and first/last timestamp.
  Result: 668,124 nodes and 677,554 relationships (loaded in about 50 s) instead of 1.19 M relationships.
- **Indexes are created after loading** (`make indexes`) so that queries can be benchmarked with and without them.
- **Re-runs are safe:** each capture is deleted and reloaded; Redis keys of a capture are replaced; the graph is rebuilt.
- **Provenance:** every capture stores file name, SHA-256, size, ingestion time, line counts, reject reasons,
  null rates, label and protocol distributions, throughput.
- **ML never uses IPs, timestamps or capture IDs as features** (they identify the device and therefore the label).

## 7. Results

Hardware: see section 3. All timings are medians of 3 runs on a warm local machine, so absolute values are small.

### MongoDB, 1,193,161 flows: without vs with indexes

| Query | No index | With index | Speed-up |
|---|---|---|---|
| Q1 attack share per capture | 0.802 s | 0.794 s | 1.0x |
| Q2 top talkers | 0.844 s | 0.839 s | 1.0x |
| Q3 protocol breakdown | 0.643 s | 0.643 s | 1.0x |
| Q4 top malicious ports | 0.586 s | 0.585 s | 1.0x |
| Q5 flows per minute (one capture) | 0.538 s | 0.192 s | 2.8x |
| Q6 scanner fan-out | 1.283 s | 1.213 s | 1.1x |
| Q7 malicious flows to port 23 | 0.320 s | 0.211 s | 1.5x |
| Q8 time window in one capture | 0.450 s | 0.002 s | 300x |
| Q9 flows to one destination IP | 0.242 s | 0.005 s | 50x |

Indexes help selective lookups (Q8, Q9); full-scan aggregations (Q1-Q4, Q6) gain nothing, and Q7 matches
about 23% of the collection, so an index helps little.

### Neo4j vs MongoDB: "which hosts contacted the same destinations as host X?"

| Case | Answer size | Neo4j | MongoDB |
|---|---|---|---|
| Host with 64,193 destinations (capture 3-1) | 0 hosts | 0.019 s | 0.295 s |
| Host in a small capture (5-1) | 11 hosts | 0.002 s | 0.002 s |

Both databases returned identical answers. For a small neighbourhood an indexed MongoDB matches Neo4j;
Neo4j's advantage appears with large fan-out. The large case has an empty answer, so it is a weak test.

### Redis vs MongoDB (capture 3-1)

| Query | Redis | MongoDB |
|---|---|---|
| Top-10 talkers | 0.31 ms | 123 ms |
| Flows per minute | 22.8 ms | 206 ms |

Redis holds 12,097 keys in 7.45 MB after a 7 s backfill, validated against the ingestion totals for every capture.
The speed comes from pre-computation; the data must be refreshed when flows change.

### Machine learning (Random Forest and XGBoost, flow features)

Training uses at most 200,000 flows per training capture; test sets are complete; seed 42; one run per setting.

| Test set | Cross-capture F1 (RF / XGB) | Cross-capture AUC | Temporal F1 (RF / XGB) | "Flag everything" F1 |
|---|---|---|---|---|
| Capture 1-1 | 0.957 / 0.957 | 0.959 / 0.955 | 0.995 / 1.000 | 0.697 |
| Capture 3-1 | 0.886 / undefined (recall 0) | 0.534 / 0.849 | 1.000 / 1.000 | 0.985 |
| Capture 34-1 | 0.322 / undefined (recall 0) | 0.970 / 0.975 | 0.990 / 0.990 | 0.957 |
| Honeypots + 20-1 | 0.021 / 0.003 | 0.853 / 0.834 | no positives in test part | 0.006 |

- **Cross-capture** = train on other captures, test on a whole unseen capture (4 folds). **Temporal** = first 70%
  of every capture for training, last 30% for testing; it is optimistic because neighbouring flows are near-copies.
- On 3-1 and 34-1 the "flag everything" baseline already scores above 0.95 F1, so F1 does not separate models there.
- Same models and features: near-perfect on a later part of a known capture, weak on an unseen capture.
  The models learn capture-specific behaviour. Random or temporal splits would have hidden this.
- Graph features (host in/out-degree from Neo4j) gave no consistent benefit; changes went in both directions.
- The false-positive rate on unseen benign devices is about 10%.
- After seeing the test folds, any further change is exploratory and must not be reported as a clean held-out score.

## 8. Limitations

Only 7 of 23 captures; single random seed; simple models with default-style settings; benchmarks on one machine and
a dataset that fits in RAM; the large-fan-out graph comparison has an empty answer; label assignment in IoT-23
was not independently verified; no Redis Streams replay and no dashboard yet.

## 9. Repository layout

```
docker-compose.yml   Makefile   requirements*.txt   pytest.ini
src/ingest/   zeek_parser.py, pipeline.py        src/mongo/   indexes.py, queries.py, benchmark.py
src/graph/    load_graph.py, graph_queries.py    src/redis_layer/  backfill.py, redis_queries.py
src/ml/       export_features.py, train.py       tests/       29 unit tests
benchmarks/   results (JSON/CSV)                 docs/        data_dictionary.md
data/         raw logs and features (not committed)
```
(Folders are named `graph` and `redis_layer`, not `neo4j` / `redis`, to avoid shadowing the Python libraries.)
