.PHONY: up down ingest indexes graph redis features train replay dashboard test bench-mongo bench-graph bench-redis all
PY ?= python3

up:
	docker compose up -d

down:
	docker compose stop

ingest:
	$(PY) src/ingest/pipeline.py

indexes:
	$(PY) src/mongo/indexes.py create

graph:
	$(PY) src/graph/load_graph.py

redis:
	$(PY) src/redis_layer/backfill.py

features:
	$(PY) src/ml/export_features.py

train:
	$(PY) src/ml/train.py

replay:
	$(PY) src/redis_layer/replay.py --capture CTU-IoT-Malware-Capture-3-1 --speed 600 --limit 20000

dashboard:
	streamlit run src/dashboard/app.py

test:
	$(PY) -m pytest -q

bench-mongo:
	$(PY) src/mongo/indexes.py drop
	$(PY) src/mongo/benchmark.py --label no_index
	$(PY) src/mongo/indexes.py create
	$(PY) src/mongo/benchmark.py --label with_index
	$(PY) src/mongo/benchmark.py --compare

bench-graph:
	$(PY) src/graph/graph_queries.py --benchmark

bench-redis:
	$(PY) src/redis_layer/redis_queries.py --benchmark

# Full pipeline (raw files must already be in data/raw/captures/)
all: up ingest indexes graph redis features train
