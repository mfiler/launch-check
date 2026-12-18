# Quick scan: app

A user scans an app's source code once. They either paste the folder path on this computer (`~` allowed) or upload the folder from the browser. The report covers App Store and Google Play rules, privacy, and leaked secrets. Uploaded copies are deleted after the scan.

## Sub-features

- `qsa-folder` scans a folder path, including one written with `~`.
- `qsa-upload` uploads a project folder, scans it, and deletes the uploaded copy.
- `qsa-missing` shows an error for a path that does not exist.
- `qsa-report` opens the app report ("App launch check: privacy, security, store rules and law").

## How to get to it (user POV)

- In "Quick scan", choose the "App" tab, then either "Folder on this computer" with "Scan folder", or "Upload the project folder" with "Upload and scan".

## Driving it with verify.mjs

Preconditions:

- `doctor` is ok.
- `{repo}/test/bad-app` exists.

Steps:

- **Open the App tab.** Step: `{"do":"click","role":"tab","name":"App"}`. The "Folder on this computer" field appears.
- **Scan by path with `~`.** Steps: `{"do":"fill","label":"Folder on this computer","value":"~/<path-to-repo-from-home>/test/bad-app"}`, then `{"do":"click","role":"button","name":"Scan folder"}`, then `{"do":"waitFor","text":"Finished scanning BadApp","timeout":120000}`. Expect the result line `8 to fix, 6 to review, 19 to check by hand, 187 with no issue` with default regions, and the link `Open the report for BadApp`.
- **Missing folder.** Fill a path that does not exist and choose "Scan folder". Expect the error `Scan failed: That folder does not exist on this computer. Paste the full path, like /Users/you/code/my-app`.
- **Upload.** Steps: `{"do":"upload","label":"Upload the project folder","path":"{repo}/test/bad-app"}`, then `{"do":"click","role":"button","name":"Upload and scan"}`. Wait for a second `Open the report for BadApp` link, or run upload on a fresh page and wait for `Finished scanning BadApp`.
- **Upload cleanup side effect.** After the upload scan, `$TMPDIR/launch-check-verify/<id>/uploads/` is empty.
- **Report.** Steps: `{"do":"follow","role":"link","name":"Open the report for BadApp"}`, then `{"do":"waitFor","role":"heading","name":"App launch check: privacy, security, store rules and law"}`. Fix items include "Users can delete their account inside the app".
- **Proof.** Capture `aria` and `screenshot` of the results list and of the report.

## Gotchas

- The committed `test/bad-app` has no fake secret. `npm test` writes one into a temporary copy. So "Secrets committed to the repository" passes in quick scans of `test/bad-app` and fails only in `npm test`.
- After a folder scan, waiting on `Finished scanning` for the upload matches the old status at once. Wait for the second report link instead, or use a fresh page.
- Uploads skip `node_modules`, builds and images by design, so an uploaded scan can differ from a folder scan when git-tracked files matter. Folder scans also read git state.
- App scans always add App Store and Google Play rules, whatever regions are ticked.
