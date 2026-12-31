"""Pack a fitted model into one small file, and fit the "might be argued" mark. Usage: pack.py practice|final OUT

The mark learns only from data/pairs_dev.jsonl: holes scored by two organisations, none used to fit the word model.
"""
import base64
import gzip
import json
import sys
from pathlib import Path

import numpy as np

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).resolve().parent.parent / "src")]
from cvejudge import judge as J  # noqa: E402
from cvejudge.cvss import PARTS  # noqa: E402
from train import ROOT, full_text, stream  # noqa: E402

MARKS = 2  # on average, mark this many of the eight parts


def fit_mark(model):
    from sklearn.linear_model import LogisticRegression
    x, y = [], []
    for r in stream("pairs_dev"):
        chance = J.chances(J.known(full_text(r), model), model)
        (_, a), (_, b) = r["scores"][:2]
        for j, p in enumerate(PARTS):
            top, row = max(chance[p].values()), np.zeros(17)
            row[j], row[8 + j] = 1, np.log((1 - top + 1e-4) / (top + 1e-4))
            row[16] = row[8 + j]
            x.append(row)
            y.append(a[p] != b[p])
    m = LogisticRegression(C=0.5, max_iter=5000).fit(np.array(x), y)
    w = m.coef_[0]
    cut = np.sort(m.predict_proba(np.array(x))[:, 1])[-MARKS * len(y) // 8]
    return {"parts": {p: [round(float(m.intercept_[0] + w[j]), 4), round(float(w[8 + j] + w[16]), 4)]
                      for j, p in enumerate(PARTS)}, "cut": round(float(cut), 4)}


def main(mode, out):
    m = np.load(ROOT / f"data/{mode}.npz")
    vecs, n, parts = m["vectors"], m["counts"], {}
    share = {(j, v): n[[x.split("/")[j] == v for x in vecs]].sum() / n.sum() for j, p in enumerate(PARTS) for v in m[f"{p}_values"]}
    lean = {v: round(float(np.log(c / n.sum()) - sum(np.log(share[j, x]) for j, x in enumerate(v.split("/")))), 3)
            for v, c in zip(vecs.tolist(), n)}
    for p in PARTS:
        w = m[f"{p}_weights"]
        w = w[1:] if len(w) == 2 else w
        scale = float(np.percentile(np.abs(w), 99.98)) / 127
        parts[p] = {"values": m[f"{p}_values"].tolist(), "bias": [round(float(b), 4) for b in m[f"{p}_bias"]], "scale": round(scale, 6),
                    "weights": base64.b64encode(np.clip(np.rint(w / scale), -127, 127).astype(np.int8).tobytes()).decode()}
    raw = {"notice": "Learned from the CVE List. Copyright (c) 1999-2026, The MITRE Corporation. CVE and the CVE logo are "
                     "registered trademarks of The MITRE Corporation. See DATA_LICENSES.md for the licence.",
           "words": "\n".join(m["vocabulary"]), "parts": parts, "vectors": lean, "argue": {"parts": {p: [0, 0] for p in PARTS}, "cut": 1}}
    raw["argue"] = fit_mark(J.Model(raw))
    blob = gzip.compress(json.dumps(raw).encode(), 9, mtime=0)
    Path(out).write_bytes(blob)
    print(len(blob), "bytes", len(vecs), "vectors", raw["argue"])


if __name__ == "__main__":
    main(*sys.argv[1:])
