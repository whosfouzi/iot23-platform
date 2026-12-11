import sys
from pathlib import Path

import pytest

pd = pytest.importorskip("pandas")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src" / "ml"))

import train  # noqa: E402


def test_build_folds_covers_all_captures_disjointly():
    rows = []
    for i in range(23):
        cid = f"CTU-Capture-{i:02d}"
        for j in range(20):
            rows.append({"capture_id": cid, "y": int(j < i)})
    df = pd.DataFrame(rows)
    folds = train.build_folds(df, n_folds=5)
    assert len(folds) == 5
    seen = [c for caps in folds.values() for c in caps]
    assert len(seen) == 23
    assert len(set(seen)) == 23
    for caps in folds.values():
        assert len(caps) in (4, 5)
