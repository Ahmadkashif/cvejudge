"""Build the one-file demo page. The model and the script go inside it, so it works offline."""
import base64
import json
from html import escape
from pathlib import Path

from .cvss import PARTS
from .judge import MODEL

HERE = Path(__file__).parent


def _find(name):
    inside = HERE / name
    return inside if inside.exists() else HERE.parent.parent / name


def examples():
    return json.loads(_find("examples/holes.json").read_text(encoding="utf-8"))


def results():
    return json.loads(_find("examples/results.json").read_text(encoding="utf-8"))


def pct(x):
    return f"{100 * x:.0f}%"


def _bars(r):
    rows = [("cvejudge", "tool"), ("Copy the most similar earlier hole", "nearest"), ("Commonest score for that type of flaw", "weakness_type"),
            ("Commonest score of all", "commonest")]
    return "".join(f'<tr><th>{name}</th><td><i style="width:{100 * r[k]["parts"]:.1f}%"></i><b>{pct(r[k]["parts"])}</b></td>'
                   f'<td class="n">{pct(r[k]["word"])}</td><td class="n">{pct(r[k]["whole"])}</td></tr>' for name, k in rows)


def _differ(two):
    return "".join(f'<li><span>{PARTS[p][0]}</span><i style="width:{x * 250:.0f}%"></i><b>{pct(x)}</b></li>'
                   for p, x in sorted(two["differ"].items(), key=lambda kv: -kv[1]))


def build():
    r = results()
    two, removed = r["two_scorers"], r["words_removed"]
    names = {p: {"name": n, "ask": q, "values": v} for p, (n, q, v) in PARTS.items()}
    data = json.dumps({"names": names, "examples": examples()}).replace("</", "<\\/")
    model = base64.b64encode(MODEL.read_bytes()).decode()
    fill = {
        "BARS": _bars(r), "DIFFER": _differ(two), "RECORDS": f"{r['records']:,}", "LEARNED": f"{r['learned_from']:,}", "HOLES": str(two["holes"]),
        "SAMEWHOLE": pct(two["second_against_first"]["whole"]), "SAMEWORD": pct(two["second_against_first"]["word"]),
        "MARKED": pct(two["mark"]["marked_and_argued"]), "FOUND": pct(two["mark"]["argued_and_marked"]),
        "PLAINMARKED": pct(two["always_mark_two_most_argued"]["marked_and_argued"]), "PLAINFOUND": pct(two["always_mark_two_most_argued"]["argued_and_marked"]),
        "GONE": pct(removed["shown_words"]), "RANDOM": pct(removed["random_words"]),
        "TABS": "".join(f'<button data-i="{i}">{escape(e["tab"])}</button>' for i, e in enumerate(examples())),
        "DATA": data, "MODEL": model, "SCRIPT": (HERE / "judge.js").read_text(encoding="utf-8"),
    }
    page = (HERE / "page.html").read_text(encoding="utf-8")
    for k, v in fill.items():
        page = page.replace(f"%%{k}%%", v)
    return page
