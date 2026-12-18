# Privacy Scanner

Point it at a website or an app's source code. It checks for the privacy, cookie consent, accessibility, legal page and app store problems that most often lead to lawsuits, regulator fines or store rejections, and writes one plain-language report.

Each finding names the law or store rule it relates to, for the places you choose: the United States, California, the United Kingdom and the European Union. App scans always add Apple App Store and Google Play rules.

**This is not legal advice, and a clean report does not make anyone lawsuit-proof.** See [What it cannot do](#what-it-cannot-do).

## Quick start

Needs [Node.js](https://nodejs.org) 20 or newer and Google Chrome.

```bash
npm install
npm start
```

Open http://127.0.0.1:4173. The page only listens on your own computer.

## What you can do on the page

- **Quick scan.** Paste a website address, paste the path of an app folder on your computer, or upload an app folder. You get a report in about a minute. Uploaded code is deleted when the scan ends.
- **Clients.** Built for agencies and for businesses with several sites or apps. Add each business, choose where its users live, and add its websites and app folders. "Scan all" scans everything. Each row shows the latest result, a "Got worse since last scan" badge, its report and its history. Each client also gets an overview report.
- **Report branding.** Your business or agency name and logo go on every report. Each report is one HTML file you can email or print to PDF.

To see a finished report first, open [`examples/example-app-report.html`](examples/example-app-report.html). It is a scan of `test/bad-app`, a made-up app with planted problems.

Clients, settings and history stay on your computer in `data/`. Set `DATA_DIR` to keep them somewhere else. Quick-scan reports go to `web-reports/` (`REPORTS_DIR`), and uploads are unpacked in `uploads/` (`UPLOADS_DIR`) and deleted after each scan. `PORT` changes the port.

## What it checks

### Websites (16 checks)

The scanner opens the site in Google Chrome four times, each time as a brand-new visitor:

1. **Clicking nothing.** Does tracking start before the visitor agrees? It records cookies (named with the [Open Cookie Database](https://github.com/jkwakman/Open-Cookie-Database)), ad pixels, session-replay tools and the consent banner.
2. **With the Global Privacy Control signal on.** Do ad pixels stop, as California requires?
3. **Clicking "reject all".** [DuckDuckGo autoconsent](https://github.com/duckduckgo/autoconsent) recognises about 2,000 consent banners and clicks their reject path. Any tracker that still receives data afterwards is reported.
4. **Reading the privacy policy** for the topics GDPR and California law require.

It also checks:
- HTTPS
- the "Do Not Sell or Share" link
- terms of service
- pixels on pages with video (the Video Privacy Protection Act)
- automated accessibility on up to four pages (WCAG 2.2 AA, using [axe-core](https://github.com/dequelabs/axe-core))
- an accessibility statement
- basic security headers
- hosting-specific advice for Shopify, WordPress, Wix, Squarespace, Webflow, Framer, Ghost, HubSpot, Vercel, Netlify, GitHub Pages and Cloudflare

Downloading a tracker's code does not count as tracking. Only requests that send data do.

### App source projects (18 checks)

Works with Expo, React Native, Flutter, native iOS and native Android. It reads files and never runs the project's code.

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
- **Security:**
  - secret keys committed to the repository
  - Supabase row level security
  - Firebase rules

## Command line

```bash
node scan.mjs https://www.example.com                          # US checks (the default)
node scan.mjs https://www.example.com --regions all            # add California, UK and EU
node scan.mjs --project ~/code/my-app --html app-report.html   # an app project
node scan.mjs --sites sites.example.txt --out reports          # many sites at once
node scan.mjs https://www.example.com --html report.html --agency "Your Agency" --logo logo.png
```

Many-site mode writes `index.html` (open this first), one report per site, and a `summary.csv` that opens in any spreadsheet. A site that errors or blocks the scanner gets its own row and does not stop the rest.

**Weekly re-scans.** Add `--history history`. Each run gets its own folder, named by date and time, and is compared with the run before it, even one from the same day. The report then lists what changed, such as "a new tracking pixel appeared". To run it every Monday at 8am on a Mac or Linux machine, add this line with `crontab -e`, using your own paths:

```
0 8 * * 1 cd /path/to/privacy-scanner && node scan.mjs --sites sites.txt --history history >> history/scan.log 2>&1
```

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
| `collect.mjs` | Opens a website and records the evidence |
| `collect-project.mjs` | Reads an app's source folder and records the evidence |
| `checks.mjs`, `app-checks.mjs` | The check registries. Each check is a small function over the evidence and names the laws it relates to in each region |
| `platforms.mjs` | Recognises the hosting platform and gives advice for it |
| `cookie-db.mjs` | Loads the Open Cookie Database and caches it in `.cache/` for a month |
| `report.mjs` | Writes the HTML reports and escapes all text taken from scanned sites |
| `changes.mjs` | Compares a scan with the previous one |
| `workspace.mjs`, `server.mjs`, `ui.html` | The local web page, clients and history |
| `scan.mjs` | The command line |

To add a check, add an entry to `checks.mjs` or `app-checks.mjs` with the laws it relates to. To add a country, add it to `JURISDICTIONS` in `engine.mjs` and give the relevant checks a rule for it.

### Tests

```bash
npm test
```

`test/bad-app` is a deliberately broken app with ten planted problems. The test fails if any check stops catching its problem. Another test fails if a check's text uses a word reports refuse, such as "legally". Run `npm test` after changing a check.

## Roadmap

- Read compiled `.ipa` and `.apk` files as well as source code.
- A second accessibility engine (IBM Equal Access) and a keyboard-only test.
- Flag Supabase policies that let anyone read every row.
- Scan from proxies in each region.
- Canada, Australia and Brazil.

## Built on

- [Playwright](https://playwright.dev) (Apache-2.0)
- [axe-core](https://github.com/dequelabs/axe-core) (MPL-2.0)
- [DuckDuckGo autoconsent](https://github.com/duckduckgo/autoconsent) (MPL-2.0)
- the [Open Cookie Database](https://github.com/jkwakman/Open-Cookie-Database) (Apache-2.0), downloaded when the scanner runs

## Licence

Apache-2.0. See [`LICENSE`](LICENSE). The software comes as is, with no warranty.
