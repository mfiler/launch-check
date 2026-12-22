# Changelog

Rule changes are listed with the law or store rule they follow, so reviewers can see what changed and why.

## 0.1.4 (21 December 2026)

- MCP server: three new tools. `list_rules` lists the checks and the rules they cite, `get_report` returns a saved scan (fix list, summary or HTML), and `compare_scans` says what changed since the last scan. MCP scans are now saved under a scan id.
- MCP tool descriptions now say when to use each tool, what each region adds, and what happens on errors, and every tool carries read-only and side-effect annotations.
- No change to the checks.

## 0.1.3 (21 December 2026)

- Shorter GitHub Action description, so the Action can be listed in the GitHub Marketplace. The README workflow example now uses `@v0.1.3`. No change to the checks.

## 0.1.2 (21 December 2026)

- Listed in the official MCP Registry as `io.github.mfiler/launch-check`. No change to the checks.

## 0.1.1 (21 December 2026)

- README badges and a one-line way to try it. More npm search keywords. No change to the checks.

## 0.1.0 (19 December 2026)

First release.

- 393 checks: 148 for websites and 245 for app and web source code and built apps (.ipa, .apk, .aab), covering privacy, cookie consent, security, money leaks, accessibility, consumer law and App Store and Google Play rules.
- Regions: United States, California, United Kingdom, European Union, Canada, Quebec, Australia and Brazil.
- A short report for people, and a Markdown fix list with every location and full citations for AI coding agents.
- `npx @mfiler/launch-check`, a GitHub Action, an MCP server for AI agents (`launch-check mcp`), a local web page for agencies, and a hosted mode.
- Known vulnerabilities in installed packages, checked against a local copy of the OSV database. Packages reached only through build tools, such as the Expo command line, are reported for review instead of as problems to fix.

### Rule corrections in this release

- `us-prechecked-consent`: the TCPA is now cited only for marketing texts and calls. Pre-ticked email boxes in the US cite the FTC Act and the FTC's 2022 dark patterns report.
- `us-hidden-fees`: the explanation now names only the fee laws for the regions scanned (California, the FTC fee rule and state laws, or Australian Consumer Law).
