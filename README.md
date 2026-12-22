# Launch Check

[![npm](https://img.shields.io/npm/v/@mfiler/launch-check)](https://www.npmjs.com/package/@mfiler/launch-check)
[![CI](https://github.com/mfiler/launch-check/actions/workflows/ci.yml/badge.svg)](https://github.com/mfiler/launch-check/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

**Try it in 30 seconds:** `npx @mfiler/launch-check https://yoursite.com`

![The top of a Launch Check report for a test app: 8 problems to fix, 6 to review, and App Store and Google Play readiness](docs/report.png)

Point it at a website or an app's source code before you launch. It checks for the privacy, security, money-leak, accessibility, consumer-law and app store problems that most often lead to lawsuits, regulator fines, surprise bills or store rejections, and writes one plain-language report. It is built for people who make sites and apps with AI tools and have no legal or security team.

Each finding names the law or store rule it relates to, for the places you choose: the United States, California, the United Kingdom, the European Union, Canada, Quebec, Australia and Brazil. App scans always add Apple App Store and Google Play rules.

**This is not legal advice, and a clean report does not make anyone lawsuit-proof.** See [What it cannot do](#what-it-cannot-do).

## Quick start

Needs [Node.js](https://nodejs.org) 20 or newer and Google Chrome.

```bash
npx @mfiler/launch-check https://www.example.com                       # scan a website
npx @mfiler/launch-check --project . --html report.html               # scan the project in this folder
npx @mfiler/launch-check serve                                         # the web page, at http://127.0.0.1:4173
```

Or work from a copy of this repository: `npm install`, then `npm start` for the page or `node scan.mjs` with the same options. The page only listens on your own computer.

Installed with npx, Launch Check keeps its caches, clients and reports in `~/.launch-check`. A copy of the repository keeps them in its own folder. Set `LAUNCH_CHECK_HOME` to choose another place.

To run it as a website other people sign in to, see [`HOSTING.md`](HOSTING.md).

## What you can do on the page

- **Quick scan.** Paste a website address, paste the path of an app folder on your computer, or upload an app folder. You get a report in about a minute. Uploaded code is deleted when the scan ends. With a folder, you can also give the live website it runs: the scan checks both and writes one report, with each finding marked "code" or "live site".
- **Clients.** Built for agencies and for businesses with several sites or apps. Add each business, choose where its users live, and add its websites and app folders. "Scan all" scans everything. Each row shows the latest result, a "Got worse since last scan" badge, its report and its history. Each client also gets an overview report.
- **Report branding.** Your business or agency name and logo go on every report. Each report is one HTML file you can email or print to PDF.
- **Fix list for an AI agent.** Every scan also gives a Markdown file listing each problem with the files and lines involved, the fix and the rule, plus instructions for an AI coding agent. Hand it to the agent and it can work through the fixes. The report itself stays short: problems first, then the checks that passed as counts.

To see a finished report first, open [`examples/example-app-report.html`](examples/example-app-report.html). It is a scan of `test/bad-app`, a made-up app with planted problems.

Clients, settings and history stay on your computer in `data/`. Set `DATA_DIR` to keep them somewhere else. Quick-scan reports go to `web-reports/` (`REPORTS_DIR`), and uploads are unpacked in `uploads/` (`UPLOADS_DIR`) and deleted after each scan. `PORT` changes the port.

## In GitHub, on every change

Add this workflow as `.github/workflows/launch-check.yml`. Each push and pull request is scanned, the fix list appears on the run's summary page, and the full report is attached to the run.

```yaml
name: Launch Check
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mfiler/launch-check@v0.1.4
        with:
          project: .                      # folder to scan
          url: https://www.example.com    # optional: the live site as well
          regions: US,US-CA,UK,EU          # or all
          fail-on: fail                   # fail, warn or never
```

## With an AI coding agent

Every report comes with a fix list (`report-fixes.md`) written for an agent: each problem with its files and lines, the fix, the rule, and instructions such as asking the owner instead of inventing a company address. Hand it to the agent.

Agents that support the Model Context Protocol (Claude Code, Cursor, Windsurf and others) can also run the scan themselves. In Claude Code:

```bash
claude mcp add launch-check -- npx -y @mfiler/launch-check mcp
```

For other agents, add a server whose command is `npx` with the arguments `-y @mfiler/launch-check mcp`. It offers five tools:

- `scan_project` scans a project folder or built app, and optionally its live site, and returns the fix list.
- `scan_website` scans a live site when you only have its address.
- `list_rules` lists the checks and the law or store rule each one cites, filtered by region, area or text.
- `get_report` returns a saved scan again, as the fix list, a summary or an HTML report for a person.
- `compare_scans` says what got better or worse since the last scan of the same site or project.

Scans made through the MCP server are saved in `~/.launch-check/mcp-scans` (or `mcp-scans/` in a copy of the repository).

The server is in the [official MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.mfiler/launch-check`, and on Glama, where you can browse its tools, see its quality score and try it in the browser before installing:

[![mfiler/launch-check MCP server](https://glama.ai/mcp/servers/mfiler/launch-check/badges/score.svg)](https://glama.ai/mcp/servers/mfiler/launch-check)

## What it checks

### Websites (148 checks)

The scanner opens the site in Google Chrome four times, each time as a brand-new visitor:

1. **Clicking nothing.** Does tracking start before the visitor agrees? It records cookies (named with the [Open Cookie Database](https://github.com/jkwakman/Open-Cookie-Database)), ad pixels, session-replay tools and the consent banner.
2. **With the Global Privacy Control signal on.** Do ad pixels stop, as California requires?
3. **Clicking "reject all".** [DuckDuckGo autoconsent](https://github.com/duckduckgo/autoconsent) recognises about 2,000 consent banners and clicks their reject path. Any tracker that still receives data afterwards is reported.
4. **Reading the privacy policy** for the topics GDPR and California law require.

It also reads the terms, refund, contact, cookie, imprint, accessibility and pricing pages it finds, the site's own JavaScript and JSON responses, its forms, and its SPF and DMARC email records. Then it checks:

- **Cookies and privacy:** banners, reject buttons, cookie lifetimes, Global Privacy Control, pixels on video and health pages, pixels that receive what visitors type, Google Fonts and other embeds that load before consent, and privacy policy topics for GDPR, UK GDPR, CCPA and other US state laws.
- **Security:** secret and AI keys in the page's JavaScript, exposed `.env`, `.git`, backup and source-map files, public API docs and GraphQL explorers, outdated libraries with known holes, session cookie flags, open CORS, card fields that bypass the payment provider, missing bot protection, and email spoofing.
- **Selling online:** price and fee display, subscription renewal and online cancellation (FTC, California, EU), refund and withdrawal policies, pre-ticked boxes, fake countdowns and "was" prices, reviews, gift cards, giveaways, SMS sign-up wording, and business identity pages (Impressum, mentions légales, UK company details).
- **Accessibility:** automated WCAG 2.2 AA tests on up to four pages with two engines ([axe-core](https://github.com/dequelabs/axe-core) and [IBM Equal Access](https://github.com/IBMa/equal-access)), a keyboard-only walk (visible focus, focus traps, skip link, menus, reachable controls), an accessibility statement, and overlay widgets that do not fix problems.
- **Second layer of consent banners:** opens the banner's settings and checks that the switches start off and that ad profiling is not switched on as "legitimate interest".
- **Sign-in, sign-up and checkout pages** linked from the home page are read for pre-ticked boxes, hidden fees and missing terms. The scan reads them and never submits them.
- **Content and children:** DMCA agent and takedown process, user-content reporting under the EU Digital Services Act and UK Online Safety Act, COPPA, the UK Children's Code, and age checks for adult content.
- **Canada, Quebec, Australia and Brazil:** the privacy officer Quebec's Law 25 requires, Brazil's data protection officer (encarregado), 7-day right to cancel and CNPJ, privacy policies in the site's own language, and Canadian and Australian law added to existing checks: CASL and the Spam Act for marketing email, Ontario's AODA and Australia's Disability Discrimination Act for accessibility, the Privacy Act 1988, and Australia's single-total-price rule.
- **Domain basics:** HTTPS redirect from the bare domain, certificate expiry, DKIM email signing and CAA records.
- **Hosting advice** for Shopify, WordPress, Wix, Squarespace, Webflow, Framer, Ghost, HubSpot, Vercel, Netlify, GitHub Pages and Cloudflare.

Downloading a tracker's code does not count as tracking. Only requests that send data do.

**The requests it makes.** Besides the four visits and the linked pages, the scan sends one plain GET to each of about 17 well-known paths that are often left exposed by mistake (such as `/.env`, `/.git/HEAD`, `/backup.zip`, `/swagger.json`) and to the source maps of a few of the site's own scripts. It first requests a page that cannot exist, so a site that answers every address with a normal page is not reported as exposed. It never sends forms, tries passwords, or load-tests a server. Any `KEY=value` lines it reads are masked before they reach the report.

### App and web source projects (251 checks)

Works with Expo, React Native, Flutter, native iOS and native Android, and with web projects (Next.js, Vue, Svelte, Astro, plain Node, Python, Ruby, PHP, Go), including Supabase and Firebase setups, Terraform, Dockerfiles and email templates. It reads files and never runs the project's code. Test and fixture folders are left out, except from the search for secrets.

- **App Store and Google Play:**
  - permission explanations
  - in-app account deletion
  - reporting and blocking for user content
  - Sign in with Apple
  - privacy manifest
  - the tracking prompt
  - payments
  - restricted Android permissions
  - target Android version
  - encryption questions
  - push notifications
  - accessibility
- **Privacy:**
  - a privacy policy link in the app
  - whether the policy names every outside service the code sends data to
  - a draft of the store privacy labels
  - children and teen users
  - database dumps and user exports committed to the repository (counts real-looking email addresses and phone numbers, never prints them)
- **Security:**
  - secret keys committed to the repository, sent to the browser or built into the app
  - Supabase row level security, policies, views and storage buckets; Firebase rules and App Check
  - routes that change or return data without checking who is calling, admin routes, and records loaded by id
  - sign-in: password hashing, rate limits, reset links, token storage and expiry, two-factor
  - injection: SQL, HTML, `eval`, shell commands, file paths, XML, redirects
  - CI workflows, GitHub Actions and dependency hygiene
- **Malicious code:** hidden and invisible characters (Trojan Source, GlassWorm), code that decodes or downloads code and runs it, code that gathers the environment, SSH keys, cloud logins or wallet files and sends them away, poisoned AI agent instruction files, hooks and editor tasks (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `.vscode/tasks.json`), and hard-coded master passwords or secret sign-in bypasses.
- **Money leaks:** paid API and AI routes with no sign-in, rate limit, answer-length cap or spend limit; SMS pumping; upload size; image-optimizer abuse; looping triggers.
- **Legal:** marketing email and text rules (CAN-SPAM, TCPA, PECR), subscriptions and cancellation, sign-up terms, AI disclosure and labelling, children's apps, copyright and takedown, open-source licences, health, biometric and other sensitive data, breach plans, data agreements, and transfers outside the EU and UK.
- **More store rules:** Billing Library and 16 KB page support, Xcode and SDK versions, reviewer sign-in, restore purchases, paywall wording, web wrappers, placeholder content, age ratings, and links to web checkout.
- **Known vulnerabilities** in installed package versions, read from npm, yarn, pnpm, Flutter, CocoaPods, Bundler and Python lockfiles and compared with the OSV database (see below).
- **Database rules:** Supabase and Postgres migrations and Prisma files are read as a model of tables, policies and functions, so a table with no row level security is found even when the policy lives in another file.

Mobile app reports open with an **app store readiness** table for each store: how many of its rules were checked, how many showed no issue, how many found a problem, and how many need a person. It is a count of rules, not a chance of approval, because people make the review decision.

## Command line

```bash
node scan.mjs https://www.example.com                          # US checks (the default)
node scan.mjs https://www.example.com --regions all            # every region, not only the US and California
node scan.mjs --project ~/code/my-app --html app-report.html   # an app project; also writes app-report-fixes.md
node scan.mjs --project build/app-release.aab                   # a built app (.ipa, .apk or .aab)
node scan.mjs --project ~/code/my-site --url https://my-site.com # the code and its live site, one report
node scan.mjs --sites sites.example.txt --out reports          # many sites at once
node scan.mjs https://www.example.com --html report.html --agency "Your Agency" --logo logo.png
node scan.mjs https://www.example.com --regions UK,EU --from UK  # see what UK visitors see
```

A built app is what the stores review. The scan reads its manifest or Info.plist, permissions, signing profile, embedded SDKs and native libraries, and adds checks only a build can answer, such as 16 KB page alignment and debuggable builds. Checks that need source code are listed as "check by hand", so scan the source folder too.

**Scanning from another region.** Sites change banners and trackers by visitor location. `--proxy http://user:pass@host:port` sends the browser visits through a proxy; `--from UK`, `--from EU` or `--from CA` uses the proxy in `LAUNCH_CHECK_PROXY_UK`, `LAUNCH_CHECK_PROXY_EU` or `LAUNCH_CHECK_PROXY_CA`. The report names the proxy host (never its password). File, certificate and email-record checks still run from this computer.

Many-site mode writes `index.html` (open this first), one report per site, and a `summary.csv` that opens in any spreadsheet. A site that errors or blocks the scanner gets its own row and does not stop the rest.

**Weekly re-scans.** Add `--history history`. Each run gets its own folder, named by date and time, and is compared with the run before it, even one from the same day. The report then lists what changed, such as "a new tracking pixel appeared". To run it every Monday at 8am on a Mac or Linux machine, add this line with `crontab -e`, using your own paths:

```
0 8 * * 1 cd /path/to/launch-check && node scan.mjs --sites sites.txt --history history >> history/scan.log 2>&1
```

**Known vulnerabilities.** Project scans compare every installed package version with a local copy of the OSV vulnerability database. Scans never download it. Run this once, then weekly:

```bash
npx @mfiler/launch-check update-osv              # npm, Pub (Flutter) and PyPI
npx @mfiler/launch-check update-osv RubyGems     # another ecosystem, named as OSV names it
```

Without it, that check asks you to run the command.

**Exit codes**, for automated builds:

| Code | Meaning |
| --- | --- |
| 0 | Nothing failed |
| 1 | A check failed, or something got worse since the last run |
| 2 | The site blocked the scanner |

## What it cannot do

- **It cannot make anyone lawsuit-proof.** Many legal questions turn on facts a scanner cannot see, such as whether a business is large enough for California's privacy law, what its contracts say, and whether a banner's wording is clear. Results that need a person are labelled "Check by hand".
- **Automated accessibility scans find only part of the problems.** Deque, which makes axe-core, reports that automated rules catch about 57% of issues. A screen-reader user should still test the site.
- **Store review is done by people.** The scanner catches the mechanical rules. It cannot predict a reviewer's judgement.
- **Results depend on where you scan from.** Many sites show EU visitors a consent banner and US visitors none. An EU or UK verdict is only reliable from an EU or UK connection, and a California verdict only from California.
- **Some sites block scanners.** The report then says "blocked" for every check instead of guessing.
- **Privacy policy checks are keyword searches.** A policy may cover a topic in other words.

Reports never use words like "compliant" or "guaranteed". The report writer refuses to produce them, because a report states findings, not legal verdicts.

## How it is built

| File | What it does |
| --- | --- |
| `engine.mjs` | The shared core: regions, `scanWebsite` and `scanProject` |
| `collect.mjs`, `collect-extra.mjs` | Open a website and record the evidence: requests, cookies, page text, scripts, forms, linked legal pages, exposed-file requests and email records |
| `collect-project.mjs` | Reads an app's source folder and records the evidence |
| `lockfiles.mjs` | Reads installed versions from npm, yarn, pnpm, Flutter, CocoaPods, Bundler and Python lockfiles |
| `schema.mjs` | Builds a database model from SQL migrations and Prisma files: tables, policies, functions and who may call or read them |
| `scripts/update-osv.mjs` | Downloads the OSV vulnerability database into `.cache/osv/` for the known-vulnerabilities check |
| `checks.mjs`, `app-checks.mjs`, `checks/*.mjs` | The check registries. Each check is a small function over the evidence and names the laws it relates to in each region. `checks/` holds one file per area: site security, US and EU site law, code security, store rules and code law |
| `platforms.mjs` | Recognises the hosting platform and gives advice for it |
| `cookie-db.mjs` | Loads the Open Cookie Database and caches it in `.cache/` for a month |
| `report.mjs` | Writes the HTML reports and escapes all text taken from scanned sites |
| `changes.mjs` | Compares a scan with the previous one |
| `workspace.mjs`, `server.mjs`, `ui.html` | The local web page, clients and history |
| `accounts.mjs`, `net-guard.mjs`, `limits.mjs` | Hosted mode only: accounts, the block on scanning private network addresses, rate limits, the scan queue and report deletion |
| `scan.mjs`, `cli.mjs` | The command line; `cli.mjs` is the `launch-check` command and also starts the page, the MCP server and the database download |
| `mcp.mjs` | The MCP server for AI agents |
| `action.yml` | The GitHub Action |
| `home.mjs` | Where caches, clients and reports are kept |
| `scripts/export-rules.mjs` | `npm run rules`: every cited law and store rule in a spreadsheet for legal review |

To add a check, add an entry to the file in `checks/` for its area, with the laws it relates to, and add cases for it in `test/cases/`. To add a country, add it to `JURISDICTIONS` in `engine.mjs` and give the relevant checks a rule for it. [`CONTRIBUTING.md`](CONTRIBUTING.md) has the details and the yearly calendar for keeping rules current, and [`CHANGELOG.md`](CHANGELOG.md) lists rule changes.

### Tests

```bash
npm test
```

`test/bad-app` is a deliberately broken app with ten planted problems. The test fails if any check stops catching its problem. `test/cases/` holds over 1,000 small cases, and every check needs at least one where it passes and one where it does not. Another test fails if a check's text uses a word reports refuse, such as "legally", or if two checks share an id. Run `npm test` after changing a check.

## Built on

- [Playwright](https://playwright.dev) (Apache-2.0)
- [axe-core](https://github.com/dequelabs/axe-core) (MPL-2.0)
- [IBM Equal Access accessibility-checker-engine](https://github.com/IBMa/equal-access) (Apache-2.0)
- [DuckDuckGo autoconsent](https://github.com/duckduckgo/autoconsent) (MPL-2.0)
- the [Open Cookie Database](https://github.com/jkwakman/Open-Cookie-Database) (Apache-2.0), downloaded when the scanner runs

## Licence

Apache-2.0. See [`LICENSE`](LICENSE). The software comes as is, with no warranty.
