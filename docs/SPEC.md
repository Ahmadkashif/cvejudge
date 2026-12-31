# What cvejudge must do

**User:** someone who reports, triages or disputes security holes, and has a description but no agreed score.

1. **Official formula.** The base score of any CVSS 3.1 vector follows section 7.1 of FIRST's specification, for all 2,592 vectors.
2. **A whole suggestion.** A description gives a value for all eight parts, a score and a severity word. Too little text is refused, not guessed.
3. **The words behind it.** Each part points to up to three places in the text that pushed the choice. Taking them out must matter more than taking out random words.
4. **What may be argued.** Parts on which two scorers are likely to differ are marked, with the other value and the score it would give. The mark must beat always marking the same two parts, on holes set aside.
5. **Command line and page.** It takes a text, a CVE number or a CVE record file, shows any published scores next to its own, and prints JSON. The demo page is one offline file that judges any pasted text and gives the same answers as the command line.
6. **Honest measurement.** Tested once on holes published after everything it learned from, against copying the most similar earlier hole, the commonest score for the weakness type and the commonest score of all.

**Out of scope:** CVSS 2, 3.0 and 4.0, temporal and environmental scores, finding or testing holes, and deciding who is right.
