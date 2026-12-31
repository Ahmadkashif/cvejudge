# Status: done

- Tests: `33 passed` (`uv run pytest`, from a clean copy; one needs Node.js and is skipped without it)
- Demo: `uv run cvejudge demo`, under a second, offline, writes `demo/index.html`

| Criterion | Evidence |
|---|---|
| 1 Official formula | `test_known_scores`, `test_every_vector_scores_between_0_and_10_with_one_decimal` |
| 2 A whole suggestion | `test_plain_cases`, `test_suggestion_is_consistent`, `test_too_little_text_is_refused` |
| 3 The words behind it | `test_words_are_real_places_in_the_text`, `test_taking_out_the_words_lowers_the_chance`. In `study/test.json`: 25% of answers change, against 4% for random words |
| 4 What may be argued | `test_marks_and_range`. In `study/test.json`: 33% of marks right and 46% of differences found, against 25% and 34% for the simple rule |
| 5 Command line and page | `test_text_command`, `test_record_file_shows_published_scores`, `test_mistakes_give_a_message`, `test_demo`, `test_page_script_gives_the_same_answers` |
| 6 Honest measurement | `study/test.json`: 85.1% of parts right, against 75.5% for copying the most similar earlier hole |

## Known gaps

- Two marks in three point at a part that the two scorers did not dispute.
- Some of the words shown are an organisation's house style, not a reason.
- Holes scored twice are not typical: many are Linux kernel or Red Hat ones.
- The other value shown for a part was changed slightly after scoring (`study/method.sha256`). No suggestion, mark or quoted figure changed.
