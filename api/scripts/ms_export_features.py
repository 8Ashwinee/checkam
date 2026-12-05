"""Step 1 of the MindSpore experiment (run with the project venv): writes the hashed character n-gram features of the
labelled messages, their labels and near-copy groups to one file that the MindSpore step reads.
  .\.venv\Scripts\python.exe scripts\ms_export_features.py"""
import os
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "api"))
sys.path.insert(0, str(ROOT / "api" / "scripts"))
os.environ.setdefault("CHECKAM_SEED_ON_START", "false")
from checkam import offline_model as om  # noqa: E402
import offline_train as ot  # noqa: E402

DIM = 4096
OUT = ROOT.parent / "_private" / "tmp" / "ms" / "features.npz"


def groups_from(hide: np.ndarray) -> np.ndarray:
    n = len(hide)
    g = -np.ones(n, dtype=int)
    k = 0
    for i in range(n):
        if g[i] >= 0:
            continue
        stack = [i]
        g[i] = k
        while stack:
            a = stack.pop()
            for b in np.where(hide[a])[0]:
                if g[b] < 0:
                    g[b] = k
                    stack.append(b)
        k += 1
    return g


rows = ot.load_rows()
y = np.array([1 if r["label"] == "scam" else 0 for r in rows], dtype=np.int32)
X = np.zeros((len(rows), DIM), dtype=np.float32)
for i, r in enumerate(rows):
    for k, v in om.features(r["text"], DIM).items():
        X[i, k] = v
g = groups_from(ot.near_copy_matrix(rows))
OUT.parent.mkdir(parents=True, exist_ok=True)
np.savez(OUT, X=X, y=y, g=g)
print("wrote", OUT, "messages", len(rows), "scam", int(y.sum()), "genuine", int((y == 0).sum()), "near-copy groups", int(g.max()) + 1)
sys.stdout.flush()
os._exit(0)
