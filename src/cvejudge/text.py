"""Cut a description into words and word pairs."""
import re

NUMBER = re.compile(r"\b(?=\w*\d)[\w.\-/]+")
WORD = re.compile(r"[a-z][a-z'\-]+|0")


def spans(text):
    """(word, start, end) for each word. Anything with a digit counts as the same word, "0"."""
    low = text.lower()
    if len(low) != len(text):  # a few letters change length in lower case
        low = "".join(c.lower() if len(c.lower()) == 1 else c for c in text)
    out, at = [], 0
    for m in NUMBER.finditer(low):
        out += [(w.group(), w.start() + at, w.end() + at) for w in WORD.finditer(low[at:m.start()])]
        out.append(("0", m.start(), m.end()))
        at = m.end()
    return out + [(w.group(), w.start() + at, w.end() + at) for w in WORD.finditer(low[at:])]


def pairs(words, text):
    """(pair, start, end) for neighbours with only spaces between them, so no pair crosses a comma or a full stop."""
    return [(f"{a[0]} {b[0]}", a[1], b[2]) for a, b in zip(words, words[1:]) if not text[a[2]:b[1]].strip(" ")]


def terms(text):
    words = spans(text)
    return [w for w, _, _ in words + pairs(words, text)]
