"""A tiny offline "looks risky" hint: hashed character n-grams into a logistic regression, trained with numpy only.

This is a first-pass hint for when the phone has no signal. It is never a verdict. It sees only the words of one message, not
the sender, the numbers' history, the campaign graph or the official channels, so it is far weaker than the full check, and the
web app must say so ("a quick check on your phone, the full check can see more").

The exported file (web/public/offline-model.json, under 300 KB) holds the weights and the exact feature spec below, so the
browser can score a message with no server and no library.

FEATURE SPEC (version 1), identical in Python and JavaScript
  1. text = NFKC(text).toLowerCase()
  2. placeholders  /\\[[a-z_]+(?::[^\\]]*)?\\]/g           -> "§"
  3. raw numbers   /\\+?[0-9][0-9 .\\-]{6,}[0-9]/g        -> "§"   (a phone number written out; the training text had them masked)
  4. every digit 0-9 -> "0"
  5. whitespace runs -> one space, trim, then wrap as " " + text + " "
  6. n-grams of 3, 4 and 5 Unicode code points (in JS: Array.from(text))
  7. hash of an n-gram = FNV-1a 32 bit over its UTF-8 bytes (offset 2166136261, prime 16777619, 32 bit wrap); bucket = hash % dim
  8. x[bucket] += 1 per n-gram, then x = 1 + ln(count) for each non-zero bucket, then L2-normalise the vector
  9. p = sigmoid(bias + sum(weights[bucket] * x[bucket])); "looks risky" when p >= threshold

JAVASCRIPT REFERENCE (see JS_REFERENCE below; it is run against the Python scores in the tests)

Training and the honest measurement live in api/scripts/offline_train.py: leave-one-out, with the message's own record and its
near-copies hidden from training, as api/scripts/evaluate.py does."""
from __future__ import annotations

import json
import math
import re
import unicodedata
from pathlib import Path

import numpy as np

NGRAMS = (3, 4, 5)
DIM = 8192
VERSION = 1
PLACEHOLDER = re.compile(r"\[[a-z_]+(?::[^\]]*)?\]")
RAWNUM = re.compile(r"\+?[0-9][0-9 .\-]{6,}[0-9]")

JS_REFERENCE = r"""
function offlineNorm(t) {
  t = t.normalize('NFKC').toLowerCase();
  t = t.replace(/\[[a-z_]+(?::[^\]]*)?\]/g, '§').replace(/\+?[0-9][0-9 .\-]{6,}[0-9]/g, '§').replace(/[0-9]/g, '0');
  return ' ' + t.replace(/\s+/g, ' ').trim() + ' ';
}
function fnv1a(s) {
  var b = new TextEncoder().encode(s), h = 2166136261;
  for (var i = 0; i < b.length; i++) { h ^= b[i]; h = Math.imul(h, 16777619) >>> 0; }
  return h >>> 0;
}
function offlineScore(model, text) {
  var cp = Array.from(offlineNorm(text)), x = {};
  model.ngrams.forEach(function (n) {
    for (var i = 0; i + n <= cp.length; i++) { var k = fnv1a(cp.slice(i, i + n).join('')) % model.dim; x[k] = (x[k] || 0) + 1; }
  });
  var z = model.bias, sq = 0, k, v;
  for (k in x) { v = 1 + Math.log(x[k]); x[k] = v; sq += v * v; }
  sq = Math.sqrt(sq) || 1;
  for (k in x) { z += model.weights[k] * x[k] / sq; }
  return 1 / (1 + Math.exp(-z));
}
"""


def normalise(text: str) -> str:
    t = unicodedata.normalize("NFKC", text or "").lower()
    t = PLACEHOLDER.sub("§", t)
    t = RAWNUM.sub("§", t)
    t = re.sub(r"[0-9]", "0", t)
    return " " + re.sub(r"\s+", " ", t).strip() + " "


def fnv1a(s: str) -> int:
    h = 2166136261
    for b in s.encode("utf-8"):
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def features(text: str, dim: int = DIM, ngrams=NGRAMS) -> dict[int, float]:
    cp = list(normalise(text))
    counts: dict[int, int] = {}
    for n in ngrams:
        for i in range(len(cp) - n + 1):
            k = fnv1a("".join(cp[i:i + n])) % dim
            counts[k] = counts.get(k, 0) + 1
    v = {k: 1.0 + math.log(c) for k, c in counts.items()}
    norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
    return {k: x / norm for k, x in v.items()}


def sparse(rows: list[dict[int, float]]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    r, c, v = [], [], []
    for i, f in enumerate(rows):
        for k, x in f.items():
            r.append(i)
            c.append(k)
            v.append(x)
    return np.array(r), np.array(c), np.array(v)


def train(rows: list[dict[int, float]], y: np.ndarray, sample_weight: np.ndarray | None = None, dim: int = DIM, l2: float = 1.0,
          steps: int = 150, lr: float = 0.15) -> tuple[np.ndarray, float]:
    """L2-regularised logistic regression, Adam, balanced classes. Pure numpy (a COO matrix kept as three arrays)."""
    n = len(rows)
    r, c, v = sparse(rows)
    sw = np.ones(n) if sample_weight is None else sample_weight.astype(float)
    pos, neg = (sw * (y == 1)).sum(), (sw * (y == 0)).sum()
    cw = np.where(y == 1, 0.5 / max(pos, 1e-9), 0.5 / max(neg, 1e-9)) * sw  # each class carries half the loss
    w, b = np.zeros(dim), 0.0
    m, s = np.zeros(dim + 1), np.zeros(dim + 1)
    for t in range(1, steps + 1):
        z = np.bincount(r, weights=v * w[c], minlength=n) + b
        p = 1 / (1 + np.exp(-np.clip(z, -30, 30)))
        e = (p - y) * cw
        g = np.append(np.bincount(c, weights=v * e[r], minlength=dim) + w * l2 / max(sw.sum(), 1), e.sum())
        m = 0.9 * m + 0.1 * g
        s = 0.999 * s + 0.001 * g * g
        step = lr * (m / (1 - 0.9 ** t)) / (np.sqrt(s / (1 - 0.999 ** t)) + 1e-8)
        w -= step[:dim]
        b -= step[dim]
    return w, float(b)


def predict(w: np.ndarray, b: float, f: dict[int, float]) -> float:
    z = b + sum(w[k] * x for k, x in f.items())
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))


def export(path: Path, w: np.ndarray, b: float, threshold: float, report: dict, selftest_texts: list[str], dim: int = DIM) -> int:
    weights = [round(float(x), 3) for x in w]
    st = [{"text": t, "p": round(predict(np.array(weights), round(b, 3), features(t, dim)), 4)} for t in selftest_texts]
    doc = {"version": VERSION, "kind": "checkam-offline-hint", "dim": dim, "ngrams": list(NGRAMS), "bias": round(b, 3), "weights": weights,
           "threshold": round(threshold, 4), "purpose": "first-pass looks-risky hint on the phone, never a verdict",
           "spec": __doc__.split("FEATURE SPEC")[1].split("JAVASCRIPT REFERENCE")[0].strip(), "eval": report, "selftest": st}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return path.stat().st_size


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def score(model: dict, text: str) -> float:
    """Score a message from the exported file alone, the way the browser does."""
    f = features(text, model["dim"], tuple(model["ngrams"]))
    z = model["bias"] + sum(model["weights"][k] * x for k, x in f.items())
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))
