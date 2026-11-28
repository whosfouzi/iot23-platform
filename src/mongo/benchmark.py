"""Benchmark the MongoDB queries (run once without indexes, once with).

    python3 src/mongo/indexes.py drop
    python3 src/mongo/benchmark.py --label no_index
    python3 src/mongo/indexes.py create
    python3 src/mongo/benchmark.py --label with_index
    python3 src/mongo/benchmark.py --compare
"""
import argparse
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import queries  # noqa: E402

OUT_DIR = Path("benchmarks")


def run(label, repeats):
    db = queries.get_db()
    indexes = sorted(i["name"] for i in db.flows.list_indexes())
    print(f"Indexes present: {indexes}\n")
    results = {}
    for name, fn in queries.QUERIES.items():
        times = []
        for _ in range(repeats):
            t = time.perf_counter()
            fn(db)
            times.append(time.perf_counter() - t)
        results[name] = {"median_s": round(statistics.median(times), 4),
                         "runs_s": [round(x, 4) for x in times]}
        print(f"{name:<32} median {results[name]['median_s']:>8.3f}s   runs {results[name]['runs_s']}")
    OUT_DIR.mkdir(exist_ok=True)
    payload = {"label": label, "repeats": repeats, "indexes": indexes,
               "n_flows": db.flows.estimated_document_count(), "results": results}
    (OUT_DIR / f"mongo_{label}.json").write_text(json.dumps(payload, indent=2))
    print(f"\nSaved benchmarks/mongo_{label}.json")


def compare():
    a = json.loads((OUT_DIR / "mongo_no_index.json").read_text())["results"]
    b = json.loads((OUT_DIR / "mongo_with_index.json").read_text())["results"]
    print(f"{'query':<32}{'no index':>10}{'with index':>12}{'speed-up':>10}")
    for name in a:
        x, y = a[name]["median_s"], b[name]["median_s"]
        print(f"{name:<32}{x:>9.3f}s{y:>11.3f}s{(x / y if y else float('inf')):>9.1f}x")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", choices=["no_index", "with_index"])
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--compare", action="store_true")
    args = ap.parse_args()
    if args.compare:
        compare()
    elif args.label:
        run(args.label, args.repeats)
    else:
        ap.error("use --label no_index|with_index, or --compare")
