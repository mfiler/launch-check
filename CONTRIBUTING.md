# Contributing to Launch Check

Thanks for helping. The most useful contributions are small: one false alarm fixed, one missing check added, one citation corrected.

## Report a problem with a result

Open an issue and pick the form that fits:

- **False alarm:** a check flagged something that is fine.
- **Missed problem:** a real problem the scan did not catch.
- **Rule out of date:** a law, store rule or citation has changed or is wrong.

Include the check id (it is in the fix list next to each item) and, if you can, the smallest piece of code or page text that shows the problem. Never paste secrets, real personal data or a client's private code.

## Add or change a check

A check is one entry in the file in `checks/` for its area. Each one is a small function that reads the evidence a scan collected and returns `pass`, `warn`, `fail` or `manual` with a plain-language explanation. It never makes network requests or runs the scanned project.

1. Find the file for the area: `site-security`, `site-legal-us`, `site-legal-eu`, `site-depth`, `intl`, `code-security`, `code-stores`, `code-legal` or `binary`.
2. Copy a nearby check and change it. Every check needs:
   - `id`: short, lowercase, unique.
   - `title`: what a good result looks like, such as "Prices shown include every mandatory fee".
   - `fix`: the specific change to make.
   - `rules`: one entry per place, `{ region, law, cite }`. Cite the section, not just the law's name. If you are not sure of a citation, say so in the pull request and have the check `warn` rather than `fail`.
   - `run(evidence, regions)`: returns `{ status, detail }`, and `evidence` (file and line, or the URL) whenever it found something.
3. Add cases to the matching file in `test/cases/`: at least one that passes and one that does not, plus a realistic look-alike that must not raise an alarm. The test suite fails if a check has no passing or no failing case.
4. Run `npm test`.

Reports must state findings, not verdicts. The report writer refuses words such as "compliant", "legally" and "guaranteed", and `npm test` fails if a check uses them.

The scanner only makes ordinary page visits and single GET requests. Do not add anything that submits forms, tries passwords, guesses URLs at volume or load-tests a server.

## Keeping the rules current

Laws and store rules change every year, and a scanner with stale rules is wrong without anyone noticing. These are the dates to check:

| When | What changes |
| --- | --- |
| June | Apple's developer conference: App Store Review Guidelines and privacy manifest rules |
| July to August | Google Play's yearly target Android version deadline (usually 31 August) and policy updates |
| January and July | New US state privacy laws and amendments often take effect |
| As announced | EU AI Act and Digital Services Act deadlines, UK and EU guidance, FTC rules |

`npm run rules` writes every citation the checks use to `catalog/rules-for-review.csv`, one row per check and rule, with empty columns for a reviewer's name, date and notes. Send that file to a lawyer for review instead of the code. Record what changed in `CHANGELOG.md`.

## Development

```bash
npm install
npm test          # all check cases, the sample bad app, the web page store, hosted mode and the MCP server
npm run audit     # slower: scans real sites in Chrome
```

By contributing you agree that your contribution is licensed under Apache-2.0, the licence of this project.
