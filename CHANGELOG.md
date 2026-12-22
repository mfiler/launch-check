# Changelog

Rule changes are listed with the law or store rule they follow, so reviewers can see what changed and why.

## 0.2.0

Launch Check is now Prooflight. The npm package is `@mfiler/prooflight`, the command is `prooflight`, the GitHub repository is `mfiler/prooflight`, the MCP Registry name is `io.github.mfiler/prooflight`, and the environment variables start with `PROOFLIGHT_` (`PROOFLIGHT_HOME`, `PROOFLIGHT_PROXY_UK` and so on). Data saved with npx now lives in `~/.prooflight`; move `~/.launch-check` there to keep old clients and reports.

Six new app checks for malicious code and exposed user data (251 app checks, 399 in all). Each follows the FTC Act s.5, CCPA/CPRA 1798.150 and GDPR / UK GDPR Art. 32 security duties.

- `code-hidden-unicode`: text-direction, tag and runs of variation-selector characters in code fail, zero-width characters warn. OWASP A03:2025 and A08:2025; CWE-1007, CWE-94; CVE-2021-42574 (Trojan Source).
- `code-obfuscated-exec`: `eval`, `new Function`, `vm` or string timers over decoded text, downloaded code that is run, and install scripts that pipe `curl` to a shell fail; code pushed off-screen and long encoded blobs next to `eval` warn. OWASP A08:2025 and A03:2025; CWE-506, CWE-95, CWE-494.
- `code-exfiltration`: the whole environment or credential and wallet files read in a file that also sends data over the network fail; credential file reads alone warn. OWASP A03:2025 and A08:2025; CWE-200, CWE-506, CWE-522; GDPR Art. 5(1)(f).
- `code-ai-agent-instructions`: hidden characters, concealment instructions, download-and-run commands and requests to send secrets in AI agent rule files fail (the 2025 Rules File Backdoor), as do VS Code tasks that run encoded or downloaded code on folder open; other folder-open tasks and Claude Code hooks that call outside URLs warn. OWASP A03:2025 and A08:2025; CWE-506, CWE-77, CWE-1007.
- `code-data-dumps`: committed SQL, CSV or TSV files with 10 or more real-looking email addresses or phone numbers fail; database and spreadsheet files the scan cannot read warn. OWASP A02:2025; CWE-538; GDPR Art. 5(1)(f) and 32.
- `code-auth-backdoor`: passwords or one-time codes compared with a value written in the code fail; one hard-coded account given admin rights, or a request header or query value compared with a hard-coded secret, warn. OWASP A07:2025; CWE-798, CWE-259, CWE-912.
- The project reader now reads `.csv`, `.tsv`, `.mdc`, `.cursorrules`, `.windsurfrules` and `.clinerules` files, and lists git-tracked database dumps and exports by name whatever their size.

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
