"""Train + evaluate Random Forest and XGBoost with leave-capture-out folds.

Every fold holds out WHOLE captures for testing (never random rows), because flows
from the same capture are near-copies of each other. Two feature sets are compared:
  flow        : per-flow features only
  flow+graph  : flow features + host in/out-degree from Neo4j

A second protocol ("temporal") trains on the first 70% of every capture's timeline and
tests on the last 30%. It is optimistic (neighbouring flows are near-copies) and is meant
to be contrasted with the cross-capture protocol, not to replace it.

Usage:
    python3 src/ml/train.py --quick                      # fast smoke test
    python3 src/ml/train.py                              # both protocols, full run
    python3 src/ml/train.py --protocol cross_capture     # only the leave-capture-out folds
"""
import argparse
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score
from sklearn.preprocessing import OrdinalEncoder

NUMERIC = ["duration", "orig_bytes", "resp_bytes", "missed_bytes", "orig_pkts",
           "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "dst_port", "hist_len"]
CATEGORICAL = ["proto", "conn_state", "service"]
GRAPH = ["src_out_degree", "src_in_degree", "dst_in_degree"]
FEATURE_SETS = {"flow": NUMERIC + CATEGORICAL,
                "flow+graph": NUMERIC + CATEGORICAL + GRAPH}
TARGET = "y"


def build_folds(df, n_folds=5):
    """Assign whole captures to balanced cross-capture folds via snake ordering by malicious rate."""
    stats = (
        df.groupby("capture_id")[TARGET]
        .agg(rate="mean", n="count")
        .reset_index()
        .sort_values(["rate", "n", "capture_id"])
    )
    cids = list(stats["capture_id"])
    k = min(n_folds, len(cids))
    if k < 2:
        raise ValueError(f"Need at least 2 captures for cross-capture evaluation, got {len(cids)}")
    buckets = [[] for _ in range(k)]
    for idx, cid in enumerate(cids):
        cycle = idx // k
        slot = idx % k if cycle % 2 == 0 else (k - 1 - idx % k)
        buckets[slot].append(cid)
    return {f"fold_{i + 1}": caps for i, caps in enumerate(buckets)}


def cap_per_capture(df, cap, seed=42):
    """Limit rows per capture (training side only) so one huge capture doesn't dominate."""
    if cap is None:
        return df
    parts = [g.sample(n=min(len(g), cap), random_state=seed) for _, g in df.groupby("capture_id")]
    return pd.concat(parts)


def prepare(train, test, features):
    num = [f for f in features if f in NUMERIC or f in GRAPH]
    cat = [f for f in features if f in CATEGORICAL]
    enc = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)

    def build(df, fit=False):
        X = df[num].copy()
        X["payload_unknown"] = df["duration"].isna().astype(int)  # computed BEFORE filling
        X[num] = X[num].fillna(-1)
        codes = enc.fit_transform(df[cat]) if fit else enc.transform(df[cat])
        for i, c in enumerate(cat):
            X[c] = codes[:, i]
        return X

    return build(train, fit=True), build(test)


def make_models(quick, with_xgb):
    models = {"RandomForest": RandomForestClassifier(
        n_estimators=30 if quick else 100, max_depth=12, min_samples_leaf=5,
        class_weight="balanced_subsample", n_jobs=-1, random_state=42)}
    if with_xgb:
        from xgboost import XGBClassifier
        models["XGBoost"] = XGBClassifier(
            n_estimators=60 if quick else 200, max_depth=6, learning_rate=0.1,
            tree_method="hist", n_jobs=-1, random_state=42, eval_metric="logloss")
    return models


def evaluate(y, pred, proba):
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y, pred, labels=[0, 1]).ravel())
    nan = float("nan")
    prec = tp / (tp + fp) if tp + fp else nan
    rec = tp / (tp + fn) if tp + fn else nan
    f1 = 2 * prec * rec / (prec + rec) if (prec == prec and rec == rec and prec + rec > 0) else nan
    fpr = fp / (fp + tn) if fp + tn else nan
    both = len(set(y)) == 2
    base = float(np.mean(y))
    return {"n_test": int(len(y)), "n_pos": int(np.sum(y)), "base_rate": base,
            "baseline_f1": 2 * base / (1 + base) if base > 0 else nan,   # "flag everything"
            "tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": prec, "recall": rec,
            "f1": f1, "fpr": fpr,
            "roc_auc": roc_auc_score(y, proba) if both else nan,
            "pr_auc": average_precision_score(y, proba) if both else nan}


def fit_predict(model_name, model, Xtr, ytr, Xte):
    if model_name == "XGBoost" and ytr.sum() > 0:
        model.set_params(scale_pos_weight=(len(ytr) - ytr.sum()) / ytr.sum())
    t0 = time.time()
    model.fit(Xtr, ytr)
    return model.predict_proba(Xte)[:, 1], round(time.time() - t0, 1)


def log_row(set_name, model_name, m):
    print(f"  {set_name:<11} {model_name:<12} P={m['precision']:.3f} R={m['recall']:.3f} "
          f"F1={m['f1']:.3f} (flag-all F1={m['baseline_f1']:.3f}) FPR={m['fpr']:.4f} "
          f"AUC={m['roc_auc']:.3f} FP={m['fp']} FN={m['fn']}  ({m['seconds']}s)", flush=True)


def run_cross_capture(df, sets, cap, quick, with_xgb):
    results, importances = [], []
    folds = build_folds(df)
    for fold, test_caps in folds.items():
        test = df[df["capture_id"].isin(test_caps)]
        train = cap_per_capture(df[~df["capture_id"].isin(test_caps)], cap)
        short = [c.replace("CTU-IoT-Malware-Capture-", "").replace("CTU-Honeypot-Capture-", "HP-") for c in test_caps]
        print(f"\n=== cross-capture {fold} ({', '.join(short)}): train {len(train):,} rows "
              f"({int(train[TARGET].sum()):,} malicious) | test {len(test):,} rows ({int(test[TARGET].sum()):,} malicious)")
        for set_name, feats in sets.items():
            Xtr, Xte = prepare(train, test, feats)
            ytr, yte = train[TARGET].values, test[TARGET].values
            for model_name, model in make_models(quick, with_xgb).items():
                proba, secs = fit_predict(model_name, model, Xtr, ytr, Xte)
                m = evaluate(yte, (proba >= 0.5).astype(int), proba)
                m.update(protocol="cross_capture", fold=fold, features=set_name, model=model_name, seconds=secs)
                results.append(m)
                log_row(set_name, model_name, m)
                for f, v in zip(Xtr.columns, model.feature_importances_):
                    importances.append({"protocol": "cross_capture", "fold": fold, "features": set_name,
                                        "model": model_name, "feature": f, "importance": float(v)})
    return results, importances


def run_temporal(df, sets, cap, quick, with_xgb, frac=0.7):
    tr_parts, te_parts = [], []
    for _, g in df.groupby("capture_id"):
        g = g.sort_values("ts")
        k = int(len(g) * frac)
        tr_parts.append(g.iloc[:k])
        te_parts.append(g.iloc[k:])
    train, test = cap_per_capture(pd.concat(tr_parts), cap), pd.concat(te_parts)
    print(f"\n=== temporal: train {len(train):,} rows (first {int(frac * 100)}% of each capture) | "
          f"test {len(test):,} rows (last {100 - int(frac * 100)}%)")
    results, importances = [], []
    yte_all = test[TARGET].values
    for set_name, feats in sets.items():
        Xtr, Xte = prepare(train, test, feats)
        ytr = train[TARGET].values
        for model_name, model in make_models(quick, with_xgb).items():
            proba, secs = fit_predict(model_name, model, Xtr, ytr, Xte)
            for cid in sorted(test["capture_id"].unique()):
                mask = (test["capture_id"] == cid).values
                m = evaluate(yte_all[mask], (proba[mask] >= 0.5).astype(int), proba[mask])
                m.update(protocol="temporal", fold="temporal:" + cid.replace("CTU-", ""),
                         features=set_name, model=model_name, seconds=secs)
                results.append(m)
                print(f"  {set_name:<11} {model_name:<12} {cid.replace('CTU-', ''):<26}", end="")
                print(f"P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} "
                      f"(flag-all F1={m['baseline_f1']:.3f}) FPR={m['fpr']:.4f}", flush=True)
            for f, v in zip(Xtr.columns, model.feature_importances_):
                importances.append({"protocol": "temporal", "fold": "temporal:all", "features": set_name,
                                    "model": model_name, "feature": f, "importance": float(v)})
    return results, importances


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/features/flows_features.parquet")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--protocol", choices=["cross_capture", "temporal", "both"], default="both")
    ap.add_argument("--max-train-per-capture", type=int, default=None)
    args = ap.parse_args()
    cap = args.max_train_per_capture or (30000 if args.quick else 200000)

    df = pd.read_parquet(args.data)
    sets = dict(FEATURE_SETS)
    if not all(c in df.columns for c in GRAPH):
        print("NOTE: graph columns not found in the file -> running 'flow' feature set only.\n"
              "      (re-run export_features.py WITHOUT --no-graph to enable 'flow+graph')")
        sets.pop("flow+graph")

    with_xgb = True
    try:
        import xgboost  # noqa: F401
    except Exception as e:  # missing libomp on macOS is the usual cause
        print(f"WARNING: XGBoost unavailable ({str(e).splitlines()[0]}) -> Random Forest only.")
        with_xgb = False

    results, importances = [], []
    if args.protocol in ("cross_capture", "both"):
        r, i = run_cross_capture(df, sets, cap, args.quick, with_xgb)
        results += r
        importances += i
    if args.protocol in ("temporal", "both"):
        r, i = run_temporal(df, sets, cap, args.quick, with_xgb)
        results += r
        importances += i

    cols = ["protocol", "fold", "features", "model", "n_test", "n_pos", "base_rate", "baseline_f1",
            "precision", "recall", "f1", "fpr", "roc_auc", "pr_auc", "tp", "fp", "tn", "fn", "seconds"]
    out = pd.DataFrame(results)[cols]
    Path("benchmarks").mkdir(exist_ok=True)
    out.to_csv("benchmarks/ml_results.csv", index=False)
    pd.DataFrame(importances).to_csv("benchmarks/ml_importance.csv", index=False)
    show = ["protocol", "fold", "features", "model", "base_rate", "baseline_f1", "precision",
            "recall", "f1", "fpr", "roc_auc", "pr_auc"]
    print("\n" + out[show].round(3).to_string(index=False))
    print("\nSaved benchmarks/ml_results.csv and benchmarks/ml_importance.csv")


if __name__ == "__main__":
    main()
