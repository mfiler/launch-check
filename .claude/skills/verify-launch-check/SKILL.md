---
name: verify-launch-check
description: Launch, drive and prove Launch Check (the local web page at server.mjs plus the scan.mjs command line) end to end. Use after changing checks, reports, the workspace page or the server, or whenever you need evidence that a scan, client, history, branding or CLI behaviour really works in Chrome.
---

# Verify Launch Check

Launch Check has two user surfaces:
- **The local web page** (primary). `node server.mjs` serves `ui.html` on 127.0.0.1. Users run quick scans, manage clients, and open reports.
- **The command line.** `node scan.mjs`.

Both call `engine.mjs`. Scans drive installed Google Chrome through playwright-core, with `channel: 'chrome'`.

Every step below goes through one helper, run from the repo root:

```bash
node .claude/skills/verify-launch-check/scripts/verify.mjs <command> [--run <id>] ...
```

Below, `V` stands for that script path:

```bash
V=.claude/skills/verify-launch-check/scripts/verify.mjs
```

## Launch

```bash
npm ci                                  # once per checkout, if node_modules is missing
node $V launch --run my-check           # omit --run to get a timestamped id
```

`launch` does the following:
- picks two free ports;
- starts `server.mjs` with an empty data dir, in a folder of its own under `$TMPDIR/launch-check-verify/<id>/`. It sets `PORT`, `DATA_DIR`, `REPORTS_DIR` and `UPLOADS_DIR`, so nothing touches the user's `data/` or `web-reports/`;
- starts a **fixture website**, a made-up "Fixture Shop" with planted problems: no privacy link, an image without alt text, plain http, and no security headers;
- waits until the page renders, `/api/workspace` answers, and the fixture site answers.

It prints JSON with `url`, `fixtureUrl`, `dataDir`, `evidence` and the two PIDs, plus `"ready": true`. If readiness fails, it prints the server log tail and exits 1. Run `stop` for that id even then.

Several runs can go side by side, each with its own `--run` id. Never drive the user's own instance: port 4173, or any server you did not launch. It holds their real client data.

## Doctor

```bash
node $V doctor --run my-check
```

Read-only. Exit 0 only when all of these hold:
- the server PID is alive;
- that PID owns the listening port (`lsof`);
- the page renders;
- the workspace API answers;
- the fixture site is ours and alive;
- HEAD is still the commit the run launched on;
- Chrome is installed.

It also lists uncommitted changes, so you know what code you are proving. Run it first whenever anything looks off.

## Drive

**Browser.** One call opens Chrome, runs a list of steps on a single page, and auto-accepts `confirm()` dialogs, recording each one. It writes `<name>.transcript.json`. On failure it also writes `<name>-failure.png`.

```bash
node $V browser --run my-check --name quick-site --steps '[{"do":"goto","path":"/"}, ...]'
node $V browser --run my-check --name quick-site --steps path/to/steps.json   # same, from a file
```

Add `--headed` to watch.

Steps (`within` scopes any locator to `{"role","name"}`, such as the `region` "Quick scan" or the `article` "Verify Co"):

| `do` | Fields | Effect |
| --- | --- | --- |
| `goto` | `path` | Open a path on the instance |
| `click`, `waitFor` | `label` or `role`+`name` or `text`, optional `exact`, `timeout` | Click, or wait until visible |
| `fill` | locator + `value` | Type into a field |
| `check` | locator + `value` (true/false) | Tick or untick a checkbox |
| `upload` | locator + `path` | Set a file or folder on a file input |
| `press` | `key` | Keyboard key |
| `expectAbsent` | locator | Fail if the element is visible (missing or hidden passes) |
| `follow` | locator of a link | Open its href in this page. Use this for report links |
| `aria`, `screenshot`, `saveHtml` | `path` (relative to the evidence dir) | Capture evidence |

Placeholders in any string:
- `{url}` is the instance;
- `{fixture}` is the fixture site;
- `{repo}` is the repo root.

Locators default to `exact: true`.

**Command line.**

```bash
node $V cli --run my-check --name cli-app -- --project test/bad-app --regions all --json {evidence}/cli-app.report.json --html {evidence}/cli-app.report.html
```

This runs `node scan.mjs <args>` in the repo. It saves stdout, stderr and the exit code as `<name>.stdout.txt`, `<name>.stderr.txt` and `<name>.json`. `{fixture}` and `{evidence}` are substituted.

**Second view of stored state.** Read-only:

```bash
node $V api --run my-check --name after /api/workspace
```

Recipes for each feature are in [features/README.md](features/README.md).

## Evidence

Everything goes to `.verify-evidence/<run-id>/` in the repo. Git ignores that folder, and `stop` never deletes it.

A proof needs all of these:
- **The real user path.** Click and type on the page, or run `scan.mjs`. Don't call engine functions or POST to `/api/*` to make a change. `api` is only for reading state back.
- **The action and the result.** Keep the transcript, plus an `aria` snapshot and a `screenshot` of the resulting state. For a scan, capture both the page status and the opened report.
- **Side effects.** For client, target, branding or history changes, read `/api/workspace` afterwards, or open the History page.
- **Exit codes for the CLI.** `0` means nothing failed. `1` means a check failed or something got worse. `2` means the site blocked the scanner. `test/bad-app` and the fixture site both exit `1`. That is the expected result, not a harness error.
- **No mocks.** The fixture site is a real HTTP site. App scans read real folders.

## Cleanup

```bash
node $V stop --run my-check
node $V list                 # runs still present on this machine
```

`stop` kills only the two PIDs recorded at launch, then deletes the run folder (data, quick reports, uploads, logs). It prints `evidenceExists: true` for `.verify-evidence/<id>/`, which it keeps. Never kill by process name, because the user may be running their own `node server.mjs`.

Run `stop` after every attempt, including failed ones.

## Helpers

- `scripts/verify.mjs` holds everything above. Its commands are `launch`, `doctor`, `browser`, `cli`, `api`, `stop` and `list`. `fixture-serve` is internal.
- The test suites still matter. Run `npm test` (planted app problems, banned report words, workspace store) before or alongside a browser proof.

## Gotchas

- Website scans need the internet once, to fetch the Open Cookie Database into `.cache/`. After that the fixture site works offline. Real sites differ by where you scan from, so prefer `{fixture}` for repeatable proofs.
- A website scan takes 20 to 90 seconds. Wait on the status text ("Finished scanning"), with a timeout of 180000 or more, never a fixed sleep.
- Scans are queued one at a time per server. Two scans in one run take twice as long.
