"""Pull the text and every CVSS 3.1 score out of the full CVE List. Usage: extract.py ALL_CVES_ZIP"""
import json
import multiprocessing as mp
import sys
import zipfile
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
PARTS = 6


def rows(job):
    path, part = job
    out, seen = DATA / f"part{part}.jsonl", 0
    with zipfile.ZipFile(path) as z, out.open("w") as f:
        for i, info in enumerate(z.infolist()):
            if i % PARTS != part or not info.filename.rpartition("/")[2].startswith("CVE-"):
                continue
            d = json.loads(z.read(info))
            meta = d["cveMetadata"]
            if meta["state"] != "PUBLISHED":
                continue
            seen += 1
            scores = []
            boxes = d["containers"]
            for box in [boxes["cna"], *boxes.get("adp", [])]:
                who = box.get("providerMetadata", {}).get("shortName", "?")
                scores += [[who, m["cvssV3_1"]["vectorString"], m["cvssV3_1"].get("baseScore")]
                           for m in box.get("metrics", []) if "vectorString" in m.get("cvssV3_1", {})]
            if not scores:
                continue
            cna = boxes["cna"]
            text = next((x["value"] for x in cna.get("descriptions", []) if x.get("lang", "").lower().startswith("en")), "")
            cwe = [x["cweId"] for p in cna.get("problemTypes", []) for x in p.get("descriptions", []) if x.get("cweId")]
            f.write(json.dumps({"id": meta["cveId"], "day": meta.get("datePublished", "")[:10], "by": meta.get("assignerShortName"),
                                "title": cna.get("title", ""), "text": text, "cwe": cwe, "scores": scores}) + "\n")
    return seen


if __name__ == "__main__":
    outer = Path(sys.argv[1])
    inner = DATA / "cves.zip"
    if not inner.exists():
        with zipfile.ZipFile(outer) as z:
            name = z.namelist()[0]
            with z.open(name) as src, inner.open("wb") as dst:
                while block := src.read(1 << 20):
                    dst.write(block)
    with mp.Pool(PARTS) as pool:
        total = sum(pool.map(rows, [(inner, p) for p in range(PARTS)]))
    lines = sorted(line for p in range(PARTS) for line in (DATA / f"part{p}.jsonl").open())
    (DATA / "scored.jsonl").write_text("".join(lines))
    for p in range(PARTS):
        (DATA / f"part{p}.jsonl").unlink()
    print(total, "published records,", len(lines), "with a CVSS 3.1 score")
