# Command line

`node scan.mjs` scans one website, an app project, or a list of sites. It prints findings grouped by region, can write JSON and branded HTML reports, and can keep dated history with a change list. The exit codes are meant for automated builds.

## Sub-features

- `cli-site` scans one URL with `--regions`, `--json` and `--html`.
- `cli-app` scans `--project <dir>`.
- `cli-batch` scans `--sites <file> --out <dir>` into `index.html`, one report per site, and `summary.csv`.
- `cli-history` keeps one folder per run with `--history <dir>`, including several runs on one day, and lists changes.
- `cli-brand` applies `--agency` and `--logo` to the HTML reports.
- `cli-exit` exits 0 when nothing failed, 1 when a check failed or something got worse, and 2 when the site blocked the scanner.

## How to get to it (user POV)

- In a terminal at the repo root, run `node scan.mjs ...`. The README "Command line" section lists the forms.

## Driving it with verify.mjs

Preconditions:

- `doctor` is ok. The CLI needs only the fixture site from the run, not the server.

Steps:

- **App project.** Run `node $V cli --run <id> --name cli-app -- --project test/bad-app --regions all --json {evidence}/cli-app.report.json --html {evidence}/cli-app.report.html`. Exit code `1`. The last stdout lines name both files, and both exist in the evidence folder.
- **One site.** Run `node $V cli --run <id> --name cli-site -- {fixture}/ --regions all --html {evidence}/cli-site.report.html`. Exit code `1`. Stdout lists `FAIL` lines for HTTPS, the privacy policy and accessibility.
- **Batch.** Write a list file to the evidence folder with two lines: the fixture URL (from `doctor`, ending in `/`) and `https://no-such-site.invalid`. `{fixture}` is not substituted inside files. Run `node $V cli --run <id> --name cli-batch -- --sites <list> --out {evidence}/batch`. Exit code `1`. The folder holds `index.html`, one HTML and one JSON report per site, and `summary.csv`. The fixture row reads `2,3,3,4` (fail, warn, needs a person, pass) with default regions, and the invalid site's row is all `error`.
- **History.** Run `--sites <list> --history {evidence}/history` twice. The first run prints `No earlier run in the history folder, so this run is the baseline.` and writes `history/<YYYY-MM-DD_HH-MM-SS-mmm>/`. The second run writes a second folder and prints `Comparing with the previous run in …/<first folder>`, then `0 change(s) since last run` for the fixture and `Nothing changed.` Its site report says `No changes since the last scan on <date>.`
- **Proof.** The `cli` command saves stdout, stderr and the exit code. Keep the written reports in `{evidence}`.

## Gotchas

- Exit code `1` is the expected result for both `test/bad-app` and the fixture. Assert the exit code, not "success".
- Relative paths resolve from the repo root, because `cli` runs there.
- HTML writing throws if a check's text uses a banned word ("legally", "compliant" and the like). `npm test` catches that statically. A thrown error here means the wording guard fired.
- `--logo` must be PNG, JPG, SVG or WebP.
- With `--history`, `--out` is ignored. Reports go to a new `<history>/<date_time>/` folder each run.
- Older history folders named by date alone (`2026-12-18`) still count as earlier runs.
- Without `--regions`, only US and California columns appear in `summary.csv` and stdout.
