# Privacy Scanner verification map

This directory is the maintained source for verifying what Privacy Scanner users can do. Read this index before driving the app, then use the matching feature file as the recipe.

## Baseline preconditions

- Launch an instance with `node $V launch --run <id>`. Here `V=.claude/skills/verify-privacy-scanner/scripts/verify.mjs`, and the repo root is the working directory.
- Every run gets an empty data dir, its own report and upload folders, and its own fixture website ("Fixture Shop") at `{fixture}`.
- `node $V doctor --run <id>` exits 0 and reports the expected `url`, `fixtureUrl` and commit.
- `.cache/open-cookie-database.csv` exists, or the machine can reach raw.githubusercontent.com once.
- `test/bad-app` is present. It is a made-up Expo app with planted problems.
- Never drive an instance this run did not launch. The user's own server on port 4173 holds real client data.

## Driving conventions

- Start each recipe from a fresh `goto /`. The workspace persists within a run, so recipes that add clients delete them at the end.
- Use labels, roles and accessible names (for example `"label":"Website address"`), never CSS or coordinates.
- Treat names as literal. `exact` defaults to true. Pass `"exact":false` only where a recipe does.
- Browser actions go through `node $V browser --run <id> --name <feature> --steps '<json>'`.
- CLI actions go through `node $V cli --run <id> --name <feature> -- <scan.mjs args>`.
- Wait on visible end states (status text, a new row, a link), never fixed sleeps. Website scans need `"timeout":180000`.

## Proof and skip reporting

- UI proof is the step transcript plus an `aria` snapshot and a `screenshot` of the resulting state.
- A scan is proven by both the page status line and the opened report (heading plus counts).
- A change to clients, targets, regions or branding is proven by a second read: `node $V api --run <id> --name <x> /api/workspace`, or a fresh `goto /`.
- CLI proof is stdout, stderr and the exit code, as saved by `cli`, plus any `--html` or `--json` file written to `{evidence}`.
- Name each evidence file after the feature and the entry point used.
- If an entry point can't be reached, report the step that failed and the unmet precondition. Never report a skipped entry point as verified through a different one.

## Feature entry contract

Each feature file has an H1 and one paragraph, then four H2s in this order:
1. `Sub-features`
2. `How to get to it (user POV)`
3. `Driving it with verify.mjs`
4. `Gotchas`

## Features

- [Quick scan: website](./quick-scan-website.md): scan one site without saving it, with regions, then open the report.
- [Quick scan: app](./quick-scan-app.md): scan an app by folder path (with `~`) or by uploading the folder.
- [Clients](./clients.md): add, rename and delete a client, set regions, add and remove targets, scan all, and the overview report.
- [History and changes](./history.md): re-scan a target, then read its history page and what changed.
- [Report branding](./branding.md): an agency name and logo that appear on reports.
- [Command line](./cli.md): `scan.mjs` for one site, an app project, a site list, and history runs.
