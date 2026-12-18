# Report branding

A business or agency saves its name and a logo under 300 KB. Reports opened afterwards show "Prepared by <name>" and the logo, so they can go to clients as they are.

## Sub-features

- `br-name` saves the agency name.
- `br-logo` uploads a PNG, JPG, SVG or WebP logo and shows a preview.
- `br-logo-remove` removes the saved logo.
- `br-applies` shows the branding on reports and history pages opened afterwards.

## How to get to it (user POV)

- Home page, "Report branding" section. The "Report branding" link in the top navigation jumps there.

## Driving it with verify.mjs

Preconditions:

- `doctor` is ok.
- A PNG under 300 KB exists. Any screenshot already in this run's evidence folder works.

Steps:

- **Name.** Step: `{"do":"fill","label":"Your business or agency name","value":"Probe Agency"}`.
- **Logo.** Step: `{"do":"upload","label":"Logo (PNG, JPG, SVG or WebP, under 300 KB)","path":"<png path>"}`.
- **Save.** Steps: `{"do":"click","role":"button","name":"Save branding"}`, then `{"do":"waitFor","role":"img","name":"Your current logo"}`. The status reads `Branding saved. Reports opened from now on use it.`
- **Stored value.** Run `node $V api --run <id> --name branding /api/workspace`. `branding.agency` is `Probe Agency`, and `branding.logoDataUri` starts with `data:image/png;base64,`.
- **Applies to reports.** Open any client report or history page. It shows `img "Probe Agency"` and `Prepared by Probe Agency`.
- **Proof.** Capture `aria` of the branding section and of a report header.

## Gotchas

- Branding applies to reports opened after saving. Quick-scan reports are saved as HTML when the scan runs, so scan again to see new branding on a quick report.
- The logo label's accessible name includes the hint text in brackets. Use the full label, exactly.
- Agency and client names are excluded from the banned-word guard, so a name like "Compliance Co" must still render. That has no recipe yet.
