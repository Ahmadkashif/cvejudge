"""The command line."""
import argparse
import json
import re
import sys
import textwrap
import time
import urllib.error
import urllib.request
from pathlib import Path

from .cvss import PARTS, parse, score, word
from .judge import TooShort, judge

RECORDS = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"


class Trouble(Exception):
    """Something the user can put right."""


def show(got, given=()):
    """The suggestion as plain text. `given` holds (organisation, vector dict) pairs already published."""
    width = f"{got['low']} to {got['high']}" if got["low"] < got["high"] else "no part is marked"
    lines = [f"SUGGESTED  {got['score']} {got['word']}   {got['vector']}", f"RANGE      {width}, if one argued part goes the other way", ""]
    for x in got["parts"]:
        name, _, values = PARTS[x["part"]]
        why = ", ".join(f'"{" ".join(w["text"].split())}"' for w in x["why"]) or "no single word; this is the usual value"
        lines.append(f"{'?' if x['argued'] else ' '} {name:<20}{values[x['pick']][0]:<9} {x['chance']:>4.0%}  {why}")
        if x["argued"]:
            lines.append(f"{'':22}or {values[x['other']][0]}, {values[x['other']][1]}: the score would be {x['score_if_other']}")
    lines += ["", "? = two scorers often differ here. Section 2 of the CVSS 3.1 specification settles what each value means."]
    for who, v in given:
        differ = [PARTS[p][0].lower() for x in got["parts"] if v[p := x["part"]] != x["pick"]]
        lines.append(f"{who} published {score(v)} {word(score(v))}; " + (f"differs on {', '.join(differ)}" if differ else "the same in every part"))
    return "\n".join(lines)


def read_record(raw):
    """(id, text, published scores) from a CVE record in the CVE List's own JSON."""
    try:
        d = json.loads(raw)
        boxes, name = d["containers"], d["cveMetadata"]["cveId"]
        cna = boxes["cna"]
        about = next(x["value"] for x in cna["descriptions"] if x["lang"].lower().startswith("en"))
    except (ValueError, KeyError, TypeError, StopIteration):
        raise Trouble("this is not a CVE record with an English description") from None
    given = {}
    for box in [cna, *boxes.get("adp", [])]:
        for m in box.get("metrics", []):
            v = parse(m.get("cvssV3_1", {}).get("vectorString"))
            if v:
                given.setdefault(box.get("providerMetadata", {}).get("shortName", "?"), v)
    return name, f"{cna['title']}. {about}" if cna.get("title") else about, list(given.items())


def fetch(name):
    m = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", name.upper())
    if not m:
        raise Trouble(f"not a CVE number: {name}")
    url = f"{RECORDS}/{m[1]}/{m[2][:-3]}xxx/{m[0]}.json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "research-client/1.0"}), timeout=20) as r:
            return r.read()
    except urllib.error.HTTPError as error:
        raise Trouble(f"{m[0]} was not found in the CVE List" if error.code == 404 else f"the CVE List answered {error.code}") from None
    except OSError as error:
        raise Trouble(f"could not reach the CVE List: {error}") from None


def read(path):
    try:
        return sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise Trouble(f"cannot read {path}: {error}") from None


def demo():
    from .page import build, examples
    start = time.time()
    for e in examples():
        print(f"{e['id']}: {textwrap.shorten(e['text'], 150)}\n")
        print(show(judge(e["text"]), [(s["by"], parse(s["vector"])) for s in e["scores"]]), "\n")
    out = Path("demo/index.html")
    out.parent.mkdir(exist_ok=True)
    out.write_text(build(), encoding="utf-8")
    print(f"Wrote {out} in {time.time() - start:.1f} s. Open it and paste any description.")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cvejudge", description="Suggest a CVSS 3.1 score from a description, and show what people may argue about.")
    sub = ap.add_subparsers(dest="do", required=True)
    a = sub.add_parser("text", help="judge a description in a text file, or - for standard input")
    a.add_argument("file")
    b = sub.add_parser("cve", help="judge a CVE by its number (fetched from the public CVE List) or a CVE record file")
    b.add_argument("cve")
    for p in (a, b):
        p.add_argument("--json", action="store_true", help="print everything as JSON")
    sub.add_parser("demo", help="judge the example holes and write demo/index.html")
    args = ap.parse_args(argv)
    try:
        if args.do == "demo":
            return demo()
        name, given = None, []
        if args.do == "text":
            text = read(args.file)
        else:
            name, text, given = read_record(read(args.cve) if args.cve.endswith(".json") else fetch(args.cve))
        got = judge(text)
        if args.json:
            print(json.dumps({"id": name, **got, "published": [{"by": w, "score": score(v), "parts": v} for w, v in given]}, indent=1))
        else:
            print(show(got, given))
    except (Trouble, TooShort) as error:
        print(f"cvejudge: {error}", file=sys.stderr)
        return 2
