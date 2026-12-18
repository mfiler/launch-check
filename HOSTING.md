# Running Launch Check as a website

By default Launch Check runs only on your own computer, and nobody else can reach it. Hosted mode turns it into a website that other people can use. Each person signs up with an email and a password and sees only their own clients and reports.

Nothing here deploys anything or signs you up for a service. You choose a host and run these steps yourself.

## What hosted mode changes

Set `HOSTED=1` to turn it on. With it on:

- **People sign in.** Passwords are stored as scrypt hashes, never as plain text. The sign-in cookie can't be read by scripts on the page, is sent only over HTTPS, and is not sent along when another site posts to yours. Every change also needs a token that only your own page has.
- **Each account sees only its own data.** Clients, scan history, branding and reports live in a separate folder for each account.
- **Scans can't reach private networks.** The scanner refuses to open addresses inside your server's own network, such as 127.0.0.1, 10.x.x.x, 192.168.x.x, or the cloud metadata address 169.254.169.254. It checks the first address and every redirect. It also checks every image, script, frame or other request the scanned page makes. Without this, a stranger could use your scanner to read things only your server can see.
- **Folder scans are off.** On a server, "a folder on this computer" would mean the server's own files. People upload their project folder instead.
- **Limits.** Sign-in, sign-up and scans are rate limited for each network address and each account. Scans wait in a queue, and only a few run at once. Uploads have a size cap and a file-count cap. A scan that runs too long is stopped.
- **Old reports are deleted** after a set number of days.
- **Strict security headers** go on every response, and the server listens on all network interfaces, not only on this computer.

## The easy way: Docker

The `Dockerfile` builds an image with Node.js and Google Chrome inside it. Chrome is the browser the scanner uses to open websites. You need [Docker](https://www.docker.com/) installed.

```bash
docker build -t launch-check .
docker run -p 8080:8080 -v launch-check-data:/data launch-check
```

Then open http://localhost:8080. The `-v launch-check-data:/data` part keeps accounts and reports when the container restarts.

Google Chrome for Linux exists only for Intel and AMD processors (x86-64). The image is built for that kind of processor. Most rented Linux servers use one. On an Apple Silicon Mac, Docker has to imitate that processor, which is slow and may not run Chrome at all.

## Put HTTPS in front

The sign-in cookie is sent only over HTTPS. Run the container behind something that provides HTTPS: most hosting platforms do this for you. If that front layer forwards requests, set `TRUST_PROXY=1` so rate limits count each visitor's real address rather than the front layer's.

## Settings

All settings are environment variables. Only `HOSTED` is required.

| Setting | What it does | Default |
| --- | --- | --- |
| `HOSTED` | `1` turns on hosted mode | off |
| `PORT` | The port the server listens on | `8080` in Docker, `4173` otherwise |
| `DATA_DIR` | Where accounts, clients and scan history are saved | `data/` |
| `REPORTS_DIR` | Where quick-scan reports are saved | `web-reports/` |
| `UPLOADS_DIR` | Where uploaded code waits during its scan | `uploads/` |
| `REPORT_RETENTION_DAYS` | Reports and scan history older than this are deleted. Checked every hour | `30` |
| `SCAN_CONCURRENCY` | How many scans run at the same time. Each one runs a Chrome, so allow about 1 GB of memory per scan | `2` |
| `MAX_QUEUED_SCANS` | How many scans one account may have waiting or running | `10` |
| `SCANS_PER_HOUR` | Scans one account may start per hour. One network address may start twice this | `30` |
| `SCAN_TIMEOUT_SECONDS` | A scan running longer than this is stopped | `300` |
| `MAX_UPLOAD_MB` | Largest upload, in megabytes | `20` |
| `MAX_UPLOAD_FILES` | Most files in one upload | `2000` |
| `TRUST_PROXY` | `1` if a front layer forwards requests and adds the visitor's address | off |
| `PUBLIC_URL` | The site's public address, such as `https://check.example.com`. Set it if requests from your own page are refused as coming from another site | not set |

Sign-in is limited to 10 tries per account and 20 per network address every 15 minutes. Sign-up is limited to 5 new accounts per network address per hour.

## Before you open it to the public

- Back up the `/data` folder. It holds every account and report.
- Leave `UNSAFE_ALLOW_ADDRESSES` unset. The tests use it to let one address on the server through the private-network block. On a real server it would reopen that hole.
- There is no password reset and no email check yet. Someone who forgets their password needs you to remove their account from `accounts.json` so they can sign up again.
- Run `npm test`. It includes `test/hosted.mjs`, which starts a hosted server and checks the protections above.
