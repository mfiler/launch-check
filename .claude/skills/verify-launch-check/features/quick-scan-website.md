# Quick scan: website

A user types a website address, picks where their users live, and gets a one-off report. Nothing is saved to a client. The report groups findings as Fix, Review, Check by hand and No issue found, and names the law each one relates to.

## Sub-features

- `qsw-regions` selects which places' rules apply (United States, California, United Kingdom, European Union).
- `qsw-scan` runs the four-visit website scan and shows a status line, a result line and a report link.
- `qsw-report` opens the HTML report with summary counts and findings.
- `qsw-json` offers the same result as JSON.
- `qsw-invalid` rejects addresses that are not http or https.

## How to get to it (user POV)

- On the home page, in the "Quick scan" section, use the "Website" tab. It is selected by default.
- The "Quick scan" link in the page's top navigation jumps there.

## Driving it with verify.mjs

Preconditions:

- `doctor` is ok for the run.
- The fixture site answers at `{fixture}`.

Steps:

- **Choose regions.** Tick United Kingdom in the quick-scan group. Step: `{"do":"check","within":{"role":"region","name":"Quick scan"},"label":"United Kingdom","value":true}`. The client cards have checkboxes with the same labels, so always scope with `within`.
- **Enter the address.** Step: `{"do":"fill","label":"Website address","value":"{fixture}/"}`.
- **Scan.** Steps: `{"do":"click","role":"button","name":"Scan website"}`, then `{"do":"waitFor","text":"Finished scanning","timeout":180000}`. The status reads `Finished scanning 127.0.0.1.` A result line follows, such as `3 to fix, 3 to review, 7 to check by hand, 104 with no issue` (US, California and UK), with the links `Open the report for 127.0.0.1` and `JSON`.
- **Open the report.** Steps: `{"do":"follow","role":"link","name":"Open the report for","exact":false}`, then `{"do":"waitFor","role":"heading","name":"Website launch check: privacy, security, accessibility and law"}`. With US, California and UK selected, the report has a "Fix (3)" heading over three numbered findings: "Pages pass automated WCAG 2.2 AA tests", "Privacy policy is linked and loads" and "Pages load over HTTPS". While the scan runs, the page shows "step N of 8" and a progress bar named "Steps finished for 127.0.0.1".
- **Proof.** Capture the page status and the report. Use `aria` and `screenshot` steps with paths `quick-site.page.aria.txt`, `quick-site.page.png`, `quick-site.report.aria.txt` and `quick-site.report.png`.

## Gotchas

- The report link's name uses the host without the port (`127.0.0.1`), while client rows use host and port.
- Results for real sites depend on where the scan runs from. Use `{fixture}` for repeatable assertions, and use a real site only when the change is about real-site behaviour.
- The page keeps earlier results in the list, so a second scan adds a second "Open the report for …" link. Assert on the newest one, or start from a fresh `goto /`.
- The first scan on a machine without `.cache/` downloads the cookie database. Without network it still runs, but cookies go unnamed.
