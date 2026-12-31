# cvejudge

Experts often disagree on how dangerous a security hole is, and the argument is usually about one or two parts of the score. cvejudge reads a hole's description, suggests each part of the standard score (CVSS 3.1), points to the words it leaned on, and marks the parts where two scorers are most likely to differ.

It uses a small word-counting model, not a language model. It never tests or attacks anything. People should still decide the score.

![The demo page: a suggested score, the lit words in the description, and the parts that may be argued](demo/screenshot.png)

## Quick start

```sh
uv run cvejudge demo                     # offline, writes demo/index.html, where you can paste any description
uv run cvejudge text report.txt          # or - to read standard input
uv run cvejudge cve CVE-2026-27877       # fetches one record from the public CVE List
uv run cvejudge cve record.json --json
```

```
SUGGESTED  7.5 High   CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
RANGE      5.3 to 8.2, if one argued part goes the other way

  Attack vector       Network    83%  "Public", "your", "being"
  Attack complexity   Low        86%  "despite", "direct", "exposed"
? Privileges required None       62%  "Public", "proxied", "being"
                      or Low, an ordinary account: the score would be 6.5
  User interaction    None       96%  "direct", "Public", "exposed"
  Scope               Unchanged  84%  "discloses", "Public", "We"
? Confidentiality     High       51%  "passwords", "all", "proxied"
                      or Low, some: the score would be 5.3
? Integrity           None       73%  "discloses", "exposed", "Public"
                      or Low, some: the score would be 8.2
  Availability        None       86%  "discloses", "converted", "possible"

? = two scorers often differ here. Section 2 of the CVSS 3.1 specification settles what each value means.
GRAFANA published 6.5 Medium; differs on privileges required
redhat-SADP published 7.5 High; the same in every part
```

It needs Python 3.12 and no other package.

## How it works

1. **Words.** The description is cut into words and pairs of words. Anything with a digit counts as "a number".
2. **Eight small models.** For each part of the score, every known word adds to or takes from each possible value. That is all, so the words behind a choice can be read straight off. The whole model is a 0.6 MB file.
3. **One whole score.** It picks the likeliest of the 1,786 combinations found in real records, leaning a little towards common ones. The points follow section 7.1 of [FIRST's specification](https://www.first.org/cvss/v3.1/specification-document).
4. **What may be argued.** From holes scored by two organisations, it learned how often they differ on each part, and how much more often when the model itself is unsure. About two parts per hole are marked, each with the other value and the score that would give.

The demo page does the same sums in the browser, and a test checks that both give the same answers.

## Measured results

The data is the [CVE List](https://github.com/CVEProject/cvelistV5) of 30 December 2026: 436,363 published records, 224,598 of them with a CVSS 3.1 score. The model learned from 193,282 holes published up to October 2026. The set-aside part, 29,694 holes published from 1 November 2026, was scored once, after the method was frozen (`study/method.sha256`).

"Right" means the same as the score in the public record, usually given by the organisation that reported the hole.

| | Parts right | Severity word right | Whole score right | Points off, on average |
|---|---|---|---|---|
| **cvejudge** | **85.1%** | **66.1%** | **38.3%** | **1.0** |
| Copy the most similar earlier hole | 75.5% | 54.7% | 22.9% | 1.3 |
| Commonest score for that type of weakness | 70.6% | 48.0% | 12.0% | 1.6 |
| Commonest score of all | 61.8% | 8.5% | 3.1% | 3.1 |

- **Unfamiliar sources.** On 747 holes from organisations with fewer than 50 earlier records, it got 79.1% of the parts and 21.8% of whole scores right. Copying got 68.5% and 11.9%.
- **The words.** Taking out the words shown for a part changed the model's answer for it in 25% of cases, against 4% for as many random words.

**How far apart are two scorers?** 769 other holes, also set aside, were scored by two organisations:

| | Parts the same | Severity word the same | Whole score the same |
|---|---|---|---|
| The second organisation against the first | 81.7% | 56.7% | 34.3% |
| cvejudge against the first | 84.1% | 66.1% | 37.8% |
| cvejudge against the second | 81.0% | 53.6% | 26.3% |

So the tool agrees with a published score about as well as a second organisation does. That does not make it as good as an expert: it learned the first organisations' habits, and nobody knows the true score.

**The "may be argued" mark:**

| | Marked parts on which they really differed | Differences that were marked |
|---|---|---|
| **cvejudge**, 2.0 marks a hole | **33%** | **46%** |
| Always mark the two most disputed parts | 25% | 34% |
| Random marks | 18% | 26% |

It beats the simple rule, but two marks in three point at a part that these two did not dispute, and more than half of the differences go unmarked. Treat it as a hint.

## Limits

- **House style.** Some of the words say more about who wrote the text than about the hole. For example, "following vulnerability" is the usual opening of Linux kernel records.
- **Only the text.** What the description leaves out, the model cannot know.
- **The two-scorer holes are not typical.** In 230 of the 769, the pair is the Linux kernel team and the US agency CISA, and not one of those pairs agrees fully. In 453, Red Hat gave the second score, and 55% agree fully. A record may also show two scores because someone disagreed, or because the second organisation copied the first.
- English only, CVSS 3.1 base scores only. Fewer than eight known words or pairs is refused.
- The percentage beside each part is the model's own confidence. It was not checked for accuracy.
- The four example holes come from the set-aside two-scorer part. They were picked after scoring, by hand, to show real disputes, including ones the mark missed.

## Do it again

Download `2026-12-30_all_CVEs_at_midnight.zip.zip` (716 MB) from the [CVE List release](https://github.com/CVEProject/cvelistV5/releases/tag/cve_2026-12-30_2300Z), then:

```sh
mkdir -p data && uv sync --group study
uv run python scripts/extract.py PATH_TO_ZIP && uv run python scripts/split.py
uv run python scripts/train.py final && uv run python scripts/pack.py final src/cvejudge/model.json.gz
uv run python scripts/study.py test
```

Settings were chosen with `train.py practice` and `study.py dev`, on September and October 2026.

## Data and licences

The code is MIT. The model and the example descriptions come from the CVE List, © 1999-2026 The MITRE Corporation, under its own terms. CVSS is owned by FIRST and used by permission. See [DATA_LICENSES.md](DATA_LICENSES.md).
