"""Each test names the acceptance criterion in docs/SPEC.md that it covers."""
import json
import random
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from cvejudge import page
from cvejudge.cli import main
from cvejudge.cvss import PARTS, every, parse, score, vector, word
from cvejudge.judge import EMPTY, TooShort, chances, judge, known, shipped
from cvejudge.text import spans, terms

ROOT = Path(__file__).resolve().parent.parent
XSS = ("A stored cross-site scripting flaw in the comment form of a made-up blog tool lets a logged-in author add a script "
       "that runs when an administrator opens the page.")
PDF = "A heap overflow in a made-up PDF viewer lets an attacker run code when a user opens a crafted file."
SQL = "An SQL injection in the login form of a made-up shop lets remote attackers without an account read and change the whole database."


def picks(text):
    return {x["part"]: x["pick"] for x in judge(text)["parts"]}


# 1. The score follows the official formula

@pytest.mark.parametrize("text, points", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0), ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8), ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6)])
def test_known_scores(text, points):
    assert score(parse(text)) == points
    assert vector(parse(text)) == text


def test_every_vector_scores_between_0_and_10_with_one_decimal():
    all_of_them = every()
    assert len(all_of_them) == 2592
    for v in all_of_them:
        s = score(v)
        assert 0 <= s <= 10 and s == round(s, 1)
        worse = {**v, "AV": "N", "AC": "L", "PR": "N", "UI": "N"}
        assert score(worse) >= s


def test_severity_words_at_the_edges():
    assert [word(x) for x in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10)] == [
        "None", "Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]


@pytest.mark.parametrize("bad", ["", None, "CVSS:4.0/AV:N", "CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:N"])
def test_bad_vectors_are_not_guessed(bad):
    assert parse(bad) is None


# 2. A description gives a whole suggestion

def test_plain_cases():
    x, p, s = picks(XSS), picks(PDF), picks(SQL)
    assert (x["AV"], x["UI"], x["S"], x["PR"]) == ("N", "R", "C", "L")
    assert (p["AV"], p["UI"], p["C"], p["I"], p["A"]) == ("L", "R", "H", "H", "H")
    assert (s["AV"], s["PR"], s["UI"], s["C"]) == ("N", "N", "N", "H")


def test_suggestion_is_consistent():
    for text in (XSS, PDF, SQL):
        got = judge(text)
        v = parse(got["vector"])
        assert got["score"] == score(v) and got["word"] == word(got["score"])
        assert got["low"] <= got["score"] <= got["high"]
        for x in got["parts"]:
            assert v[x["part"]] == x["pick"] != x["other"]
            assert x["score_if_other"] > 0
            assert x["score_if_other"] == score({**v, x["part"]: x["other"]})
        chance = chances(known(text, shipped()), shipped())
        assert all(abs(sum(c.values()) - 1) < 1e-6 for c in chance.values())


@pytest.mark.parametrize("text", ["", "Hello world", "12345 67 89", "Критическая уязвимость в программе", "\x00\x00 \n"])
def test_too_little_text_is_refused(text):
    with pytest.raises(TooShort):
        judge(text)


# 3. The words shown are in the text and matter

def test_words_are_real_places_in_the_text():
    text = "İçerik 🦊 " + XSS  # letters that change length in lower case must not shift the places
    for x in judge(text)["parts"]:
        assert len(x["why"]) <= 3
        ends = sorted((w["start"], w["end"]) for w in x["why"])
        assert all(a[1] <= b[0] for a, b in zip(ends, ends[1:]))
        for w in x["why"]:
            assert text[w["start"]:w["end"]] == w["text"] and w["push"] > 0
            assert not EMPTY & set(w["text"].lower().split())
    assert "cross-site" in " ".join(w["text"] for x in judge(text)["parts"] if x["part"] == "UI" for w in x["why"]).lower()


def test_taking_out_the_words_lowers_the_chance():
    model, lower, total = shipped(), 0, 0
    for text in [XSS, PDF, SQL] + [e["text"] for e in page.examples()]:
        found = known(text, model)
        for x in judge(text)["parts"]:
            left = {t: (a, b) for t, (a, b) in found.items() if all(b <= w["start"] or a >= w["end"] for w in x["why"])}
            after = chances(left, model)[x["part"]]
            lower += x["why"] != [] and after[x["pick"]] / after[x["other"]] < x["chance"] / x["other_chance"]
            total += x["why"] != []
    assert lower / total > 0.9


def test_pairs_stop_at_punctuation():
    assert "remotely the" not in terms("It works remotely. The attack")
    assert {"heap overflow", "crafted file"} <= set(terms("Heap overflow, crafted file"))
    assert [w for w, _, _ in spans("libfoo 1.2.3 and CVE_2026_0001")] == ["libfoo", "0", "and", "0"]


# 4. Parts that may be argued

def test_marks_and_range():
    marked = 0
    for text in (XSS, PDF, SQL):
        got = judge(text)
        cut = shipped().argue["cut"]
        reach = [got["score"]] + [x["score_if_other"] for x in got["parts"] if x["argued"]]
        assert (got["low"], got["high"]) == (min(reach), max(reach))
        assert all(x["argued"] == (x["dispute"] >= cut) for x in got["parts"])
        marked += sum(x["argued"] for x in got["parts"])
    assert 1 <= marked <= 15


# 5. The command line and the page

def test_text_command(tmp_path, capsys):
    f = tmp_path / "hole.txt"
    f.write_text(XSS)
    assert not main(["text", str(f)])
    out = capsys.readouterr().out
    assert out.startswith("SUGGESTED") and "CVSS:3.1/AV:N" in out and "User interaction" in out
    assert not main(["text", str(f), "--json"])
    assert json.loads(capsys.readouterr().out)["vector"] == judge(XSS)["vector"]


def test_record_file_shows_published_scores(tmp_path, capsys):
    record = {"cveMetadata": {"cveId": "CVE-2099-0001"}, "containers": {"cna": {
        "title": "Made-up blog tool", "providerMetadata": {"shortName": "made-up"}, "descriptions": [{"lang": "en", "value": XSS}],
        "metrics": [{"cvssV3_1": {"vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"}}, {"other": {}}]}}}
    f = tmp_path / "r.json"
    f.write_text(json.dumps(record))
    assert not main(["cve", str(f)])
    assert re.search(r"made-up published .*differs on attack vector", capsys.readouterr().out)
    f.write_text('{"containers": []}')
    assert main(["cve", str(f)]) == 2


@pytest.mark.parametrize("args", [["cve", "CVE-1"], ["cve", "../../etc"], ["text", "/no/such/file"]])
def test_mistakes_give_a_message(args, capsys):
    assert main(args) == 2
    assert "cvejudge:" in capsys.readouterr().err


def test_demo(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    main(["demo"])
    html = (tmp_path / "demo/index.html").read_text()
    assert "published" in capsys.readouterr().out
    assert "%%" not in html and not re.search(r'(src|href)="', html)
    assert "The MITRE Corporation" in html and "owned by FIRST" in html


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js to run the page's script")
def test_page_script_gives_the_same_answers():
    words = [w for w in shipped().where if " " not in w]
    rng = random.Random(7)
    texts = [XSS, PDF, SQL, "İçerik 🦊 über v1.2_3 größe " + PDF] + [e["text"] for e in page.examples()]
    texts += [" ".join(rng.choices(words, k=rng.randint(9, 60))) for _ in range(150)]
    script = (ROOT / "src/cvejudge/judge.js").read_text() + """
const fs = require("fs"), zlib = require("zlib"), [file, list] = JSON.parse(fs.readFileSync(0));
const m = unpack(JSON.parse(zlib.gunzipSync(fs.readFileSync(file))));
console.log(JSON.stringify(list.map(t => { const g = judge(t, m); return [g.vector, g.score, g.low, g.high,
  g.parts.map(x => [x.argued, x.other, x.why.map(w => t.slice(w[0], w[1]))])]; })));"""
    got = subprocess.run(["node", "-e", script], input=json.dumps([str(ROOT / "src/cvejudge/model.json.gz"), texts]),
                         capture_output=True, text=True, check=True).stdout
    for text, js in zip(texts, json.loads(got), strict=True):
        py = judge(text)
        assert js == [py["vector"], py["score"], py["low"], py["high"],
                      [[x["argued"], x["other"], [w["text"] for w in x["why"]]] for x in py["parts"]]]


# 6. The measured results are the ones shown

def test_results_file_matches_the_study():
    assert page.results() == json.loads((ROOT / "study/test.json").read_text())
