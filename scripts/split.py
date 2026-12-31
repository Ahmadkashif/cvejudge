"""Split the scored records by date, and put holes with two scorers in their own files.

train    published before 1 September 2026
dev      September and October 2026, for choosing settings
test     from 1 November 2026, scored once
pairs    scored by two organisations. Never used for training. Halved by a hash of the id: one half for
         choosing the "might be argued" mark, the other for scoring it once
"""
import collections
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from cvejudge.cvss import parse, score  # noqa: E402

# printed while looking at the data, so they belong to the design half
SEEN = {"CVE-2024-26994", "CVE-2026-42587", "CVE-2023-1989", "CVE-2025-13772", "CVE-2024-10925", "CVE-2026-33937",
        "CVE-2026-29004", "CVE-2026-40033"}
files = {n: (ROOT / f"data/{n}.jsonl").open("w") for n in ("train", "dev", "test", "pairs_dev", "pairs_test")}
count, wrong = collections.Counter(), 0
for line in (ROOT / "data/scored.jsonl").open():
    r = json.loads(line)
    first = {}
    for who, text, points in r["scores"]:
        v = parse(text)
        if v and who not in first:
            first[who] = v
            wrong += points is not None and abs(score(v) - points) > 0.001
    if not first or len(r["text"].split()) < 5:
        count["left out"] += 1
        continue
    r["scores"] = [[who, v] for who, v in first.items()]
    if len(first) > 1:
        half = int(hashlib.sha256(r["id"].encode()).hexdigest(), 16) % 2
        part = "pairs_test" if half and r["id"] not in SEEN else "pairs_dev"
    else:
        part = "train" if r["day"] < "2026-09-01" else "dev" if r["day"] < "2026-11-01" else "test"
    count[part] += 1
    files[part].write(json.dumps(r) + "\n")
print(dict(count), "| published score differs from the formula:", wrong)
