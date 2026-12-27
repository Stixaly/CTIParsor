# What Stage 1 does not read, by cause (#983)

[ingestion-983.md](ingestion-983.md) compares the reader before and after a change. This page counts what is
left out, by cause, on the eight reports of the in-house set, and gives the reason for three thresholds.

```bash
python -m evaluation.ingestion_losses_983 data/eval/inhouse --json out.json
```

The reports are numbered in the order of their identifiers. No text, name or address of a report is printed.
OCR used Tesseract; no language model and no vision model ran.

## The losses

| Cause | Kind | 1 | 2 | 3 | 4 | 5 | 6 | 7 (HTML) | 8 | Total |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| Words of the text layer missing from the text read | absent | 0 | 0 | 0 | 0 | 0 | 0 | – | 0 | **0 of 30,391** |
| Images dropped for their shape, limit of 6 | absent | 0 | 2 | 0 | 4 | 0 | 1 | – | 0 | **7** |
| Images dropped for their shape, limit of 12 | absent | 0 | 0 | 0 | 1 | 0 | 0 | – | 0 | **1** |
| Images dropped because repeated on three pages | absent | 0 | 6 | 0 | 0 | 0 | 0 | – | 0 | **6** |
| Images dropped because small | absent | 10 | 1 | 0 | 9 | 0 | 1 | – | 0 | **21** |
| Pages without text and without OCR | absent | 0 | 0 | 0 | 0 | 0 | 0 | – | 0 | **0** |
| Evidence sentences with other text in the middle | broken | 20 | 32 | 5 | 18 | 0 | 7 | 0 | 0 | **82 of 249** |
| Evidence sentences with a word missing | absent | 0 | 1 | 2 | 0 | 0 | 0 | 0 | 0 | **3 of 249** |
| Words cut by a line or glued to a neighbour | broken | 11 | 1 | 4 | 29 | 10 | 2 | – | 10 | **67 of 30,391** |
| Pages read by OCR, without their structure | broken | 1 | 3 | 0 | 0 | 0 | 0 | – | 0 | **4 of 175** |
| Characters of running headers and footers | noise | 1,116 | 1,966 | 0 | 567 | 0 | 0 | – | 0 | **3,649 of 281,920** |
| Characters of the menus of the site | noise | – | – | – | – | – | – | 0 | – | **0 of 7,194** |

The words are those of four characters or more. The evidence sentences are the distinct quotes that the
annotators gave for a technique; one counts as whole when nine of its words in ten are found together.

**The main loss is the order of the text, not the text.** No word of the text layer is lost, but one evidence
sentence in three (82 of 249) is read with other text in the middle of it. The lines of a table cell are mixed
with those of the next cell, and a side column is written between two lines of the body. Then a quote cannot be
found in the text, and a model reads two sentences as one. The three reports without this loss are two pages
printed on one sheet and the HTML page. The others are laid out in tables or in columns.

The three thresholds below do not change this loss. It needs a reader that follows the layout, which is the
subject of #965: reports 1, 2, 4 and 6 are its examples, and the count above is the number to bring down.

The noise is small: the running headers of three PDFs are 1.3 % of the characters.

The images kept by the triage are read only when figure reading is on. Vector drawings are not in this count:
the triage looks at raster images only.

## The three thresholds

### Shape of a figure: 6 becomes 12

The 7 images over a ratio of 6 were looked at one by one. Five are screenshots with content: a list of files,
a list of scheduled scripts, two pieces of attack code and one of decompiled code. One of them holds the
address that serves the payload. Two are captions drawn over an image box, with nothing to read. The five
screenshots go from 6.2 to 10.8, the two captions are at 8.6 and 12.6. At 12, all five are kept, with one
caption: one more call to the vision model for nothing.

12 is chosen on these 7 images, so it is not proved on others. Banners under 48 points of height are still
dropped by their size. ADR-0032 counted 6 banners over a ratio of 6 in its corpus: the cost of a wrong
image is one call, and the cost of a dropped one is evidence that nobody sees.

### Text on a scanned page: the 50 characters stay, the margins no longer count

A page with 50 characters or more was read as a text page, so the line that a scanner stamps on each page
prevented the OCR. The text in the top and bottom margins (a tenth of the page, 84 points at most) is now left
out of the count.

No page of the in-house set is in this case, so the gain is not measured here: the rule is tested on made
pages. What is measured is that it does no harm. Four text pages of report 4 have an image over half of the
page. They have 158, 156, 119 and 973 characters, of which 139, 104, 108 and 962 are outside the margins. All
four are still read as text, and the four scanned pages of reports 1 and 2 are still read by OCR. The limit of
50 stays for this reason: a limit above 104 would send a page of figures with their captions to OCR.

### Text of a captured page: the 200 characters stay, the menus no longer count

A page whose article did not load has only its menus, which are often longer than 200 characters. The text in
the menus, headers, footers and side columns is now left out, except in an article or around one. A page
refused for this reason has its own message. When the count fails, the page is judged on its whole text, as
before.

The rule is tested in a real Chromium on made pages: menus alone are refused; an article with menus, a page
without any of these tags, and an article inside a header are captured. The in-house set has one saved page,
without such tags, so the frequency of the case on real sites is **not measured**.

## Not measured

- How many wrong objects the mixed sentences cause.
- The five reports of real use: their files are not in the evaluation folder, only the list of them is.
- DOCX: the in-house set has none.
- Whether the text of the 5 recovered screenshots gives more correct objects: this needs a run with the
  vision model.
