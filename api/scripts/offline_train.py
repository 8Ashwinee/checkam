"""Train and honestly evaluate the offline hint model on the labelled messages (87 scam, 180 genuine).

Leave-one-out with the same hiding rules as evaluate.py: for every message the model is trained without that message's own
record and without its near-copies (similarity >= 0.75 after masking), so a repost can never answer for itself. The reported
precision and recall come from those held-out scores. The threshold is picked on those same held-out scores, so the numbers at
the chosen threshold are slightly optimistic; the numbers at a fixed 0.5 are shown beside them.

  python scripts/offline_train.py --dim 8192            # evaluate, write web/public/offline-model.json
  python scripts/offline_train.py --no-write            # evaluate only
"""
import argparse
import difflib
import json
import os
import re
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "api"))
os.environ.setdefault("CHECKAM_SEED_ON_START", "false")
from checkam import config, offline_model as om  # noqa: E402
from checkam.adapters.data import data  # noqa: E402

OUT = ROOT / "web" / "public" / "offline-model.json"


def _norm(s: str) -> str:
    return re.sub(r"\[[A-Z_]+(?::[^\]]*)?\]|[^\w]+", " ", s or "").lower().strip()


def load_rows() -> list[dict]:
    rows = data().sql(f"SELECT id, text, label FROM {config.ZETARIS_DB}.messages", why="offline hint training")
    return sorted((r for r in rows if (r["text"] or "").strip()), key=lambda r: r["id"])


def near_copy_matrix(rows: list[dict]) -> np.ndarray:
    n = len(rows)
    t = [_norm(r["text"]) for r in rows]
    m = np.eye(n, dtype=bool)
    for i in range(n):
        for j in range(i + 1, n):
            if t[i] and t[j] and difflib.SequenceMatcher(None, t[i], t[j]).quick_ratio() >= 0.75 and difflib.SequenceMatcher(None, t[i], t[j]).ratio() >= 0.75:
                m[i, j] = m[j, i] = True
    return m


def metrics(y: np.ndarray, p: np.ndarray, t: float) -> dict:
    pred = p >= t
    tp, fp = int((pred & (y == 1)).sum()), int((pred & (y == 0)).sum())
    fn, tn = int((~pred & (y == 1)).sum()), int((~pred & (y == 0)).sum())
    pr = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    return {"threshold": round(float(t), 4), "precision": round(pr, 3), "recall": round(rc, 3), "false_alarm_rate": round(fp / (fp + tn) if fp + tn else 0, 3),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def auc(y: np.ndarray, p: np.ndarray) -> float:
    pos, neg = p[y == 1], p[y == 0]
    return float(((pos[:, None] > neg[None, :]).sum() + 0.5 * (pos[:, None] == neg[None, :]).sum()) / (len(pos) * len(neg)))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dim", type=int, default=om.DIM)
    ap.add_argument("--l2", type=float, default=1.0)
    ap.add_argument("--steps", type=int, default=150)
    ap.add_argument("--no-write", action="store_true")
    ap.add_argument("--loose", action="store_true", help="hide only the message's own record")
    a = ap.parse_args()
    rows = load_rows()
    y = np.array([1 if r["label"] == "scam" else 0 for r in rows])
    feats = [om.features(r["text"], a.dim) for r in rows]
    hide = np.eye(len(rows), dtype=bool) if a.loose else near_copy_matrix(rows)
    p = np.zeros(len(rows))
    for i in range(len(rows)):
        keep = ~hide[i]
        idx = np.where(keep)[0]
        w, b = om.train([feats[j] for j in idx], y[idx], dim=a.dim, l2=a.l2, steps=a.steps)
        p[i] = om.predict(w, b, feats[i])
    ths = np.unique(np.round(p, 4))
    best = max(ths, key=lambda t: (metrics(y, p, t)["precision"] * metrics(y, p, t)["recall"] * 2 / max(metrics(y, p, t)["precision"] + metrics(y, p, t)["recall"], 1e-9)))
    # an alarm that cries wolf on genuine messages costs trust: among thresholds with a false alarm rate of at most 10 percent, take the best recall
    calm = [t for t in ths if metrics(y, p, t)["false_alarm_rate"] <= 0.10]
    chosen = min(calm, key=lambda t: -metrics(y, p, t)["recall"] + 1e-6 * t) if calm else best
    report = {"n": len(rows), "scam": int(y.sum()), "genuine": int((y == 0).sum()), "method": "leave-one-out, own record and near-copies hidden" if not a.loose else "leave-one-out, own record hidden",
              "auc": round(auc(y, p), 3), "at_0.5": metrics(y, p, 0.5), "at_best_f1": metrics(y, p, best), "at_chosen_far_le_10pct": metrics(y, p, chosen),
              "dim": a.dim, "l2": a.l2, "steps": a.steps,
              "caveat": "threshold chosen on the same held-out scores, so the chosen-point numbers are slightly optimistic; messages are the project's own labelled set, not live traffic"}
    print(json.dumps(report, indent=2))
    if a.no_write:
        return
    w, b = om.train(feats, y, dim=a.dim, l2=a.l2, steps=a.steps)
    probes = ["MTN: you won 5,000,000 FCFA. Send 10000 to 677 12 34 56 to claim your prize now", "Bonjour, ton colis est arrive, a demain au bureau.",
              "Orange Money: Vous avez recu 5000 FCFA de Jean. Nouveau solde 12000 FCFA.", "Cher client, votre compte sera suspendu, cliquez http://mtn-cm.top/verif",
              "Hello éè ☃ test [PHONE:671-abc] +237 671 17 24 00"]
    size = om.export(OUT, w, b, float(chosen), report, probes, a.dim)
    print(f"wrote {OUT} ({size} bytes)")
    sys.stdout.flush()
    os._exit(0)  # the Java bridge to Zetaris can keep the process alive


if __name__ == "__main__":
    main()
