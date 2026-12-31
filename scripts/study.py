"""Measure the tool. Usage: study.py dev|test  (the test part was scored once, see README)"""
import collections
import gzip
import json
import multiprocessing as mp
import random
import sys
from pathlib import Path

import numpy as np

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).resolve().parent.parent / "src")]
from cvejudge import judge as J  # noqa: E402
from cvejudge.cvss import PARTS, score, word  # noqa: E402
from train import ROOT, full_text, matrix, stream, vocabulary  # noqa: E402

PART = sys.argv[1] if len(sys.argv) > 1 else "dev"
MODEL = ROOT / ("data/practice.json.gz" if PART == "dev" else "src/cvejudge/model.json.gz")
LEARN = ["train"] if PART == "dev" else ["train", "dev"]
KEYS = list(PARTS)
model = J.Model(json.loads(gzip.decompress(MODEL.read_bytes()))) if __name__ != "__main__" or MODEL.exists() else None


def one(r):
    text = full_text(r)
    try:
        got = J.judge(text, model)
    except J.TooShort:
        return None
    pick = {x["part"]: x["pick"] for x in got["parts"]}
    return pick, {x["part"]: x["dispute"] for x in got["parts"]}, {x["part"]: x["argued"] for x in got["parts"]}, {
        x["part"]: x["other"] for x in got["parts"]}


def blank(r):
    """Take out the words shown as reasons, or as many random others, and see if the part's likeliest value changes."""
    found = J.known(full_text(r), model)
    chance, rng, out = J.chances(found, model), random.Random(r["id"]), []
    shown_from = [t for t in found if not J.EMPTY & set(t.split())]
    for p in KEYS:
        first, second = sorted(chance[p], key=chance[p].get)[::-1][:2]
        why = J.reasons(p, first, second, found, model)
        if not why:
            continue
        spots = [(w["start"], w["end"]) for w in why]
        dice = [found[t] for t in rng.sample(shown_from, min(len(why), len(shown_from)))]
        res = []
        for gone in (spots, dice):
            left = {t: at for t, at in found.items() if all(at[1] <= a or at[0] >= b for a, b in gone)}
            c = J.chances(left, model)[p]
            res.append(max(c, key=c.get) != first)
        out.append(res)
    return out


def marks(picks, truth):
    same = np.array([[a[p] == b[p] for p in KEYS] for a, b in zip(picks, truth)])
    s = np.array([[score(a), score(b)] for a, b in zip(picks, truth)])
    return {"parts": round(float(same.mean()), 4), "whole": round(float(same.all(1).mean()), 4),
            "word": round(float(np.mean([word(a) == word(b) for a, b in s])), 4),
            "points_off": round(float(np.abs(s[:, 0] - s[:, 1]).mean()), 3),
            "each": {p: round(float(x), 4) for p, x in zip(KEYS, same.mean(0))}}


def nearest(records, learned):
    """The score of the most similar earlier hole: word overlap weighted by rarity (TF-IDF)."""
    words = [w for w in vocabulary(LEARN) if " " not in w]
    a, b = matrix(stream(*LEARN), words), matrix(records, words)
    seen = np.bincount(a.indices, minlength=len(words))
    rare = (np.log(a.shape[0] / np.maximum(seen, 1)) * (seen < 0.1 * a.shape[0])).astype(np.float32)
    for m in (a, b):
        m.data = rare[m.indices]
        size = np.sqrt(np.bincount(np.repeat(np.arange(m.shape[0]), np.diff(m.indptr)), m.data ** 2, m.shape[0]))
        m.data /= np.repeat(np.maximum(size, 1e-9), np.diff(m.indptr)).astype(np.float32)
    a, best = a.T.tocsr(), []
    for i in range(0, b.shape[0], 100):
        near = (b[i:i + 100] @ a).toarray()
        best += [(int(j), float(near[k, j])) for k, j in enumerate(near.argmax(1))]
    return [learned[j] for j, _ in best], [s for _, s in best]


def main():
    records = list(stream(PART))
    truth = [r["scores"][0][1] for r in records]
    learned = [r["scores"][0][1] for r in stream(*LEARN)]
    groups, homes = collections.defaultdict(collections.Counter), collections.Counter()
    for r in stream(*LEARN):
        groups[(r["cwe"] or ["-"])[0]]["/".join(r["scores"][0][1].values())] += 1
        homes[r["by"]] += 1
    common = collections.Counter("/".join(v.values()) for v in learned).most_common(1)[0][0]
    as_dict = lambda s: dict(zip(KEYS, s.split("/")))  # noqa: E731
    by_type = [(groups.get((r["cwe"] or ["-"])[0]) or {common: 1}) for r in records]
    by_type = [as_dict(max(g, key=g.get)) for g in by_type]
    with mp.Pool(4) as pool:
        picks = list(pool.imap(one, records, 200))
        sample = random.Random(0).sample(records, 3000)
        gone = [x for part in pool.imap(blank, sample, 100) for x in part]
        pairs = list(stream("pairs_" + PART))
        judged = pool.map(one, pairs, 50)
    common_pick = as_dict(common)
    refused = sum(x is None for x in picks)  # too short to judge: counted with the commonest score instead
    picks = [x[0] if x else common_pick for x in picks]
    kept = [i for i, x in enumerate(judged) if x]
    pairs, judged = [pairs[i] for i in kept], [judged[i] for i in kept]
    near, close = nearest(records, learned)
    out = {"part": PART, "records": len(records), "learned_from": len(learned), "refused_as_too_short": refused, "tool": marks(picks, truth), "nearest": marks(near, truth),
           "weakness_type": marks(by_type, truth), "commonest": marks([as_dict(common)] * len(records), truth)}
    fresh = [i for i, r in enumerate(records) if homes[r["by"]] < 50]
    far = [i for i, s in enumerate(close) if s < 0.5]
    for name, ids in (("little_known_organisations", fresh), ("no_close_earlier_text", far)):
        out[name] = {"records": len(ids), "tool": marks([picks[i] for i in ids], [truth[i] for i in ids]),
                     "nearest": marks([near[i] for i in ids], [truth[i] for i in ids])}
    out["words_removed"] = {"cases": len(gone), "shown_words": round(float(np.mean([a for a, _ in gone])), 4),
                            "random_words": round(float(np.mean([b for _, b in gone])), 4)}

    first, second = [r["scores"][0][1] for r in pairs], [r["scores"][1][1] for r in pairs]
    differ = np.array([[a[p] != b[p] for p in KEYS] for a, b in zip(first, second)])
    marked = np.array([[x[2][p] for p in KEYS] for x in judged])
    chance = np.array([[x[1][p] for p in KEYS] for x in judged])
    rate = np.array([[a[p] != b[p] for p in KEYS] for a, b in ((r["scores"][0][1], r["scores"][1][1]) for r in stream("pairs_dev"))]).mean(0)
    often = np.zeros_like(marked)
    often[:, np.argsort(-rate)[:2]] = True
    from sklearn.metrics import roc_auc_score
    hits = lambda m: {"marks_per_hole": round(float(m.sum(1).mean()), 2), "marked_and_argued": round(float(differ[m].mean()), 4),  # noqa: E731
                      "argued_and_marked": round(float(m[differ].mean()), 4)}
    both = [{a[p], b[p]} == {x[0][p], x[3][p]} for a, b, x in zip(first, second, judged) for p in KEYS if a[p] != b[p]]
    out["two_scorers"] = {
        "holes": len(pairs), "second_against_first": marks(second, first), "tool_against_first": marks([x[0] for x in judged], first),
        "tool_against_second": marks([x[0] for x in judged], second), "differ": {p: round(float(x), 4) for p, x in zip(KEYS, differ.mean(0))},
        "any_part_would_be": round(float(differ.mean()), 4), "mark": hits(marked), "always_mark_two_most_argued": hits(often),
        "ranking": round(float(roc_auc_score(differ.ravel(), chance.ravel())), 4),
        "ranking_by_part_only": round(float(roc_auc_score(differ.ravel(), np.tile(rate, len(pairs)))), 4),
        "tool_named_both_values": round(float(np.mean(both)), 4)}
    (ROOT / f"study/{PART}.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
