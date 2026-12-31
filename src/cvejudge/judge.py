"""Suggest a CVSS 3.1 score from a description, with the words behind it and the parts people may argue about."""
import base64
import gzip
import json
import math
from array import array
from functools import lru_cache
from pathlib import Path

from .cvss import PARTS, score, vector, word
from .text import pairs, spans

MODEL = Path(__file__).with_name("model.json.gz")
COMMON = 0.2  # how much the choice leans towards whole scores that are common; chosen on the practice months
# words that say nothing by themselves, so they are never shown as a reason
EMPTY = set("""0 a an and are as at be been before by can could for from has have in into is it its may of on or prior
 such that the their this through to up use used uses using via was were when which will with within""".split())


LEAST_TERMS = 8


class TooShort(ValueError):
    pass


class Model:
    def __init__(self, raw):
        self.raw = raw
        self.where = {w: i for i, w in enumerate(raw["words"].split("\n"))}
        self.parts = {}
        for p, m in raw["parts"].items():
            w = array("b", base64.b64decode(m["weights"]))
            n = len(self.where)
            rows = [w[i:i + n] for i in range(0, len(w), n)]
            if len(rows) == 1:  # two values: one row, and its opposite
                rows = [array("b", (-x for x in rows[0])), rows[0]]
            self.parts[p] = (m["values"], rows, m["scale"], m["bias"])
        self.vectors = [(v.split("/"), lean) for v, lean in raw["vectors"].items()]
        self.argue = raw["argue"]


@lru_cache
def shipped():
    return Model(json.loads(gzip.decompress(MODEL.read_bytes())))


def known(text, model):
    """{term: (start, end) of its first use} for the terms the model knows."""
    words, out = spans(text), {}
    for t, a, b in words + pairs(words, text):
        if t in model.where:
            out.setdefault(t, (a, b))
    return out


def chances(found, model):
    """{part: {value: chance}} from the known terms."""
    ids, size, out = [model.where[t] for t in sorted(found)], math.sqrt(max(len(found), 1)), {}
    for p, (values, rows, scale, bias) in model.parts.items():
        fits = [1 / (1 + math.exp(-(sum(row[i] for i in ids) * scale / size + b))) for row, b in zip(rows, bias)]
        out[p] = {v: max(f / sum(fits), 1e-9) for v, f in zip(values, fits)}
    return out


def choose(chance, model):
    """The likeliest whole score. Only combinations seen in real records are allowed."""
    logs = {p: {v: math.log(c) for v, c in chance[p].items()} for p in PARTS}
    best = max(model.vectors, key=lambda x: sum(logs[p][v] for p, v in zip(PARTS, x[0])) + COMMON * x[1])
    return dict(zip(PARTS, best[0]))


def dispute(p, chance, model):
    """The chance that two human scorers differ on this part."""
    top = max(chance[p].values())
    unsure = math.log((1 - top + 1e-4) / (top + 1e-4))
    base, slope = model.argue["parts"][p]
    return 1 / (1 + math.exp(-(base + slope * unsure)))


def reasons(p, pick, other, found, model, most=3):
    """The words that push hardest towards the pick and away from the runner-up."""
    values, rows, scale, _ = model.parts[p]
    up, down = rows[values.index(pick)], rows[values.index(other)]
    size, out = math.sqrt(len(found) or 1), []
    push = sorted(((up[model.where[t]] - down[model.where[t]]) * scale / size, t) for t in found if not EMPTY & set(t.split()))
    for gain, t in reversed(push):
        a, b = found[t]
        if gain <= 0 or len(out) == most:
            break
        if all(b <= x["start"] or a >= x["end"] for x in out):
            out.append({"start": a, "end": b, "push": round(gain, 3)})
    return out


def judge(text, model=None):
    model = model or shipped()
    found = known(text, model)
    if len(found) < LEAST_TERMS:
        raise TooShort(f"only {len(found)} known words or word pairs here, and a suggestion needs {LEAST_TERMS}")
    chance = chances(found, model)
    pick = choose(chance, model)
    points, parts = score(pick), []
    for p in PARTS:
        # the other value may not leave a hole that harms nothing: that would score 0
        other = max((v for v in chance[p] if v != pick[p] and score({**pick, p: v}) > 0), key=chance[p].get)
        swapped = score({**pick, p: other})
        odds = dispute(p, chance, model)
        why = reasons(p, pick[p], other, found, model)
        parts.append({"part": p, "pick": pick[p], "chance": chance[p][pick[p]], "other": other, "other_chance": chance[p][other],
                      "score_if_other": swapped, "dispute": odds, "argued": odds >= model.argue["cut"],
                      "why": [{**w, "text": text[w["start"]:w["end"]]} for w in why]})
    low, high = points, points
    for x in parts:
        if x["argued"]:
            low, high = min(low, x["score_if_other"]), max(high, x["score_if_other"])
    return {"vector": vector(pick), "score": points, "word": word(points), "low": low, "high": high,
            "known_terms": len(found), "parts": parts}
