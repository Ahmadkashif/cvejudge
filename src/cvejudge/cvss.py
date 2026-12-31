"""The CVSS 3.1 base score, from the official specification, sections 2 and 7.1.
CVSS is owned by FIRST and used by permission: https://www.first.org/cvss/v3.1/specification-document"""
import re
from itertools import product

# part: (name, question, {value: (label, meaning)}), the worst value first
PARTS = {
    "AV": ("Attack vector", "Where must the attacker be?", {
        "N": ("Network", "anywhere, across the network"), "A": ("Adjacent", "on the same local network"),
        "L": ("Local", "on the machine, or a user opens a file"), "P": ("Physical", "touching the device")}),
    "AC": ("Attack complexity", "Does it depend on luck or preparation?", {
        "L": ("Low", "it works every time"), "H": ("High", "it needs conditions the attacker does not control")}),
    "PR": ("Privileges required", "Does the attacker need an account?", {
        "N": ("None", "no account"), "L": ("Low", "an ordinary account"), "H": ("High", "an administrator account")}),
    "UI": ("User interaction", "Must someone else do something?", {
        "N": ("None", "nobody"), "R": ("Required", "a person must click, open or visit")}),
    "S": ("Scope", "Does the harm go beyond the weak part itself?", {
        "C": ("Changed", "it reaches other parts"), "U": ("Unchanged", "it stays inside")}),
    "C": ("Confidentiality", "Can secrets be read?", {"H": ("High", "all or the important ones"), "L": ("Low", "some"), "N": ("None", "no")}),
    "I": ("Integrity", "Can data be changed?", {"H": ("High", "all or the important data"), "L": ("Low", "some"), "N": ("None", "no")}),
    "A": ("Availability", "Can it be brought down?", {"H": ("High", "fully, or for good"), "L": ("Low", "slowed or in part"), "N": ("None", "no")}),
}
SECTION = {"AV": "2.1.1", "AC": "2.1.2", "PR": "2.1.3", "UI": "2.1.4", "S": "2.2", "C": "2.3.1", "I": "2.3.2", "A": "2.3.3"}
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def roundup(x):
    """Appendix A of the specification."""
    n = round(x * 100000)
    return n / 100000 if n % 10000 == 0 else (n // 10000 + 1) / 10


def score(v):
    """The base score of a {part: value} dict."""
    iss = 1 - (1 - CIA[v["C"]]) * (1 - CIA[v["I"]]) * (1 - CIA[v["A"]])
    changed = v["S"] == "C"
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    ease = 8.22 * AV[v["AV"]] * AC[v["AC"]] * PR[v["S"]][v["PR"]] * UI[v["UI"]]
    return roundup(min((1.08 if changed else 1) * (impact + ease), 10))


def word(points):
    return "None" if points == 0 else "Low" if points < 4 else "Medium" if points < 7 else "High" if points < 9 else "Critical"


def parse(text):
    """A CVSS:3.1 vector as a dict, or None."""
    if not re.match(r"CVSS:3\.[01]/", text or ""):
        return None
    got = dict(p.split(":", 1) for p in text.split("/")[1:] if ":" in p)
    v = {k: got.get(k) for k in PARTS}
    return v if all(v[k] in PARTS[k][2] for k in PARTS) else None


def vector(v):
    return "CVSS:3.1/" + "/".join(f"{k}:{v[k]}" for k in PARTS)


def every():
    """All 2,592 possible base vectors."""
    return [dict(zip(PARTS, values)) for values in product(*(PARTS[k][2] for k in PARTS))]
