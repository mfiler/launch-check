# Clients

An agency or business saves each client with the places its users live and its websites and app folders. "Scan all" scans every target in order with progress text. Each row then shows the latest counts, with Report, History, Scan and Remove actions. An overview report sums up the client.

## Sub-features

- `cl-add` adds a client by name.
- `cl-regions` ticks the client's regions. They apply from the next scan.
- `cl-target-add` adds a website address or an app folder path.
- `cl-scan-all` scans every target and shows progress, then `Finished scanning N.`.
- `cl-row` shows the last scan time, the counts, and links per target.
- `cl-overview` opens "Findings for <client>" with one row per target.
- `cl-rename` renames a client.
- `cl-target-remove` removes a target after a confirm dialog. Its past scans are kept.
- `cl-delete` deletes a client after a confirm dialog.

## How to get to it (user POV)

- Home page, "Your clients" section. Each client is a card (an `article` named after the client).

## Driving it with verify.mjs

Preconditions:

- `doctor` is ok.
- No client named `Verify Co` exists. If one does, delete it first with the `cl-delete` step.

Steps:

- **Add a client.** Steps: `{"do":"fill","label":"Add a client","value":"Verify Co"}`, then `{"do":"click","role":"button","name":"Add client"}`, then `{"do":"waitFor","role":"heading","name":"Verify Co"}`. The status says `Added Verify Co. Now add its websites and apps.`
- **Regions.** Step: `{"do":"check","within":{"role":"article","name":"Verify Co"},"label":"United Kingdom","value":true}`. A second view, `/api/workspace`, shows `"regions":["US","US-CA","UK"]`.
- **Add a website, then an app.** Steps: `{"do":"fill","label":"Add a website address or app folder","value":"{fixture}/"}`, then `{"do":"click","within":{"role":"article","name":"Verify Co"},"role":"button","name":"Add"}`, then `{"do":"waitFor","role":"rowheader","name":"127.0.0.1","exact":false}`. Repeat with `{repo}/test/bad-app`, waiting for rowheader `bad-app`.
- **Scan all.** Steps: `{"do":"click","role":"button","name":"Scan all (2)"}`, then `{"do":"waitFor","text":"Finished scanning 2","timeout":240000}`. Each row's Result cell shows counts. With default regions, bad-app shows `7 to fix, 2 to review, 6 to check by hand`.
- **Overview.** Steps: `{"do":"follow","role":"link","name":"Open the overview report for Verify Co"}`, then `{"do":"waitFor","role":"heading","name":"Findings for Verify Co"}`. The table has one row per target with Fix, Review, Check by hand and No issue found counts.
- **Rename.** Steps: `{"do":"click","role":"button","name":"Rename Verify Co"}`, then `{"do":"fill","label":"New name for Verify Co","value":"Verify Co Renamed"}`, then `{"do":"click","role":"button","name":"Save name"}`, then `{"do":"waitFor","role":"heading","name":"Verify Co Renamed"}`.
- **Remove a target.** Steps: `{"do":"click","role":"button","name":"Remove 127.0.0.1:<fixturePort>"}`, then `{"do":"expectAbsent","role":"rowheader","name":"127.0.0.1","exact":false}`. The transcript records the confirm dialog text.
- **Delete the client.** Steps: `{"do":"click","role":"button","name":"Delete Verify Co Renamed"}`, then `{"do":"expectAbsent","role":"heading","name":"Verify Co Renamed"}`.
- **Proof.** Capture `aria` and `screenshot` after Scan all, the overview, and `/api/workspace` after each change.

## Gotchas

- The whole client list redraws after every change. Filling the next field before the redraw lands loses the text, and the page shows `Type a website address or an app folder path.` Always wait for the new row or heading before the next fill.
- Row button names include the target label: `Scan 127.0.0.1:<port>`, `Remove bad-app`, `Report for bad-app`, `History (1) for bad-app`. Read the fixture port from `launch` or `doctor`.
- The "Add" button exists on every client card, so scope it with `within`.
- Confirm dialogs are auto-accepted by the harness. A journey that should cancel needs a harness change, so don't claim a cancel path is verified.
- Scans are queued per server. "Scan all" with a website takes at least as long as one website scan.
