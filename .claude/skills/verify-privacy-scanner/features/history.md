# History and changes

Each saved scan of a client's target is kept. The History page lists every scan, newest first, with counts and what changed since the scan before. A row shows a "Got worse since last scan" badge when a later scan is worse.

## Sub-features

- `hi-rescan` re-scans one target with its row's Scan button.
- `hi-page` opens "Scan history for <target>" with one entry per scan.
- `hi-diff` shows "First scan. Later scans are compared with this one." on the oldest entry, and "Nothing changed since the scan before." or a list of changes on later ones.
- `hi-worse` shows the row badge when a check got worse.
- `hi-old-report` opens an older scan's report from the history page.

## How to get to it (user POV)

- On a client card, a target row's "History (N)" link. Each entry links to that scan's report.

## Driving it with verify.mjs

Preconditions:

- `doctor` is ok.
- A client has the fixture site as a target, scanned once. Follow the first four steps of [Clients](./clients.md) with one target.

Steps:

- **Re-scan.** Steps: `{"do":"click","role":"button","name":"Scan 127.0.0.1:<fixturePort>"}`, then `{"do":"waitFor","role":"link","name":"History (2) for 127.0.0.1:<fixturePort>","timeout":180000}`.
- **Open history.** Steps: `{"do":"follow","role":"link","name":"History (2) for 127.0.0.1:<fixturePort>"}`, then `{"do":"waitFor","role":"heading","name":"Scan history for 127.0.0.1:<fixturePort>"}`. There are two articles. The newest reads `Nothing changed since the scan before.`, and the oldest reads `First scan. Later scans are compared with this one.`
- **Open an old report.** Follow the link `Scan of <date> at <time> UTC`. The report heading appears.
- **Proof.** Capture `aria` of the page row and of the history page.

## Gotchas

- The fixture site does not change between scans, so this recipe proves "no change". To prove `hi-worse`, change what a target serves between scans. For example, point the target at an app folder copy and plant a problem between scans. That path has no recipe yet, so report it as not verified.
- The change list ignores counts that move every week, such as how many elements failed an accessibility rule. A count change alone is not a "change".
- History survives "Remove" on a target and comes back if the same target is added again.
