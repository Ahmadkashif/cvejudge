"""Fit the word model. Usage: train.py practice|final

practice  learns from train, for choosing settings on dev
final     learns from train and dev, and is the one that ships
It is one plain linear model per part of the score. Fitting takes a few minutes and under 700 MB.
"""
import json
import resource
import sys
import time
import warnings
import zlib
from array import array
from collections import Counter
from pathlib import Path

import numpy as np
import scipy.sparse as sp
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import SGDClassifier

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from cvejudge.cvss import PARTS  # noqa: E402
from cvejudge.text import terms  # noqa: E402

ALPHA, ROUNDS, LEAST = 3e-6, 15, 30


def stream(*names):
    for n in names:
        with (ROOT / f"data/{n}.jsonl").open() as f:
            yield from map(json.loads, f)


def full_text(r):
    return f"{r['title']}. {r['text']}" if r["title"] else r["text"]


def vocabulary(names):
    """Every word or pair found in at least LEAST records. Counts by hash first, so rare pairs never fill memory."""
    rough = np.zeros(1 << 23, np.int32)
    for r in stream(*names):
        rough[[zlib.crc32(t.encode()) & 0x7FFFFF for t in set(terms(full_text(r)))]] += 1
    keep, exact = (rough >= LEAST).tolist(), Counter()
    for r in stream(*names):
        exact.update(t for t in set(terms(full_text(r))) if keep[zlib.crc32(t.encode()) & 0x7FFFFF])
    return sorted(t for t, n in exact.items() if n >= LEAST)


def matrix(records, words):
    """One row per record: 1/sqrt(n) for each of its n known terms."""
    where, cols, ends = {w: i for i, w in enumerate(words)}, array("i"), array("q", [0])
    for r in records:
        cols.extend(sorted({where[t] for t in terms(full_text(r)) if t in where}))
        ends.append(len(cols))
    ends = np.array(ends)
    n = np.diff(ends)
    values = np.repeat(1 / np.sqrt(np.maximum(n, 1)), n).astype(np.float32)
    return sp.csr_matrix((values, np.array(cols, np.int32), ends), shape=(len(n), len(words)))


def fit(x, y):
    warnings.simplefilter("ignore", ConvergenceWarning)
    m = SGDClassifier(loss="log_loss", alpha=ALPHA, max_iter=ROUNDS, tol=None, random_state=0, average=True).fit(x, y)
    if len(m.classes_) == 2:
        return m.classes_, np.vstack([-m.coef_, m.coef_]), np.array([-m.intercept_[0], m.intercept_[0]])
    return m.classes_, m.coef_, m.intercept_


def main(mode):
    start, names = time.time(), ["train", "dev"] if mode == "final" else ["train"]
    words = vocabulary(names)
    x = matrix(stream(*names), words)
    print(x.shape, f"{time.time() - start:.0f} s", flush=True)
    answers = ["/".join(r["scores"][0][1][p] for p in PARTS) for r in stream(*names)]
    out = {"vocabulary": np.array(words)}
    for j, p in enumerate(PARTS):
        out[f"{p}_values"], weights, out[f"{p}_bias"] = fit(x, np.array([a.split("/")[j] for a in answers]))
        out[f"{p}_weights"] = weights.astype(np.float32)
    seen = Counter(answers)
    out["vectors"], out["counts"] = np.array(list(seen)), np.array(list(seen.values()))
    np.savez(ROOT / f"data/{mode}.npz", **out)
    print(mode, len(answers), "records", f"{time.time() - start:.0f} s,",
          resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024, "MB")


if __name__ == "__main__":
    main(sys.argv[1])
