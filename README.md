# RecordReport (BETA)

[![Download RecordReport for Windows](https://img.shields.io/badge/Download-Windows%20installer%20%28beta%29-blue)](https://github.com/nova-jb-dev/RecordReport/releases/latest/download/RecordReport-Setup.exe)

> **This is a beta.** Check any record before you publish it.

**RecordReport** (`0.2.0`, Brackley Dev) is a local-first Windows and Linux desktop application for checking **DMARC**, **SPF**, and **DKIM** records directly against authoritative DNS, importing DMARC aggregate reports safely, identifying real mail senders, and progressing domains cleanly through the four rollout stages:

1. **Fix records** — repair broken SPF, DKIM, or DMARC syntax and missing alignment before enforcing anything
2. **Monitor** (`p=none`) — collect aggregate reports and verify every real sender is passing and aligned
3. **Quarantine** (`p=quarantine`) — isolate unauthenticated mail once the five-rule readiness gate is met
4. **Reject** (`p=reject`) — enforce full DMARC protection (with parked domains fast-pathed when ready)

Read the [User guide](docs/user-guide.md) (also built into the `?` button inside the app) for step-by-step screenshots of reading reports and moving a domain forward.

Built with **Go 1.27**, **Wails v3**, **pure-Go SQLite** (`modernc.org/sqlite`, CGo-free), and **Svelte 5** (offline bundled fonts, zero remote web calls).

---

## Screenshots

*(Captured via Playwright headless Chromium against the built frontend bundle using invented RFC 2606 domains and RFC 5737/3849 IPs.)*

| Dashboard (Light) | Dashboard (Dark) |
| --- | --- |
| ![Dashboard Light](docs/screenshots/01-dashboard-light.png) | ![Dashboard Dark](docs/screenshots/01-dashboard-dark.png) |

| Estate (Light) | Estate (Dark) |
| --- | --- |
| ![Estate Light](docs/screenshots/03-estate-light.png) | ![Estate Dark](docs/screenshots/03-estate-dark.png) |

| Client View (Light) | Client View (Dark) |
| --- | --- |
| ![Client Light](docs/screenshots/04-client-light.png) | ![Client Dark](docs/screenshots/04-client-dark.png) |

| Domain Rollout & SPF Tree (Dark) | Reports & Senders (Light) |
| --- | --- |
| ![Domain Dark](docs/screenshots/05-domain-dark.png) | ![Reports Light](docs/screenshots/06-reports-light.png) |

| Settings (Light) | User Guide (Dark) |
| --- | --- |
| ![Settings Light](docs/screenshots/07-settings-light.png) | ![Guide Dark](docs/screenshots/08-guide-dark.png) |

All 14 light and dark screenshots live in [docs/screenshots/](docs/screenshots/).

---

## Privacy & What Touches the Network

RecordReport is designed so **client domains, reports, email headers, and databases never leave your machine**:

- **No accounts, no cloud sync, no telemetry, no crash reporting.**
- **No mailbox access and no DNS provider APIs.** You drop or browse for report files manually and apply suggested DNS records in your own DNS control panel.
- **Local storage:** everything is stored in a single per-user SQLite database (`%LOCALAPPDATA%\RecordReport\recordreport.db` on Windows; `$XDG_DATA_HOME/RecordReport/recordreport.db` or `~/.local/share/RecordReport/recordreport.db` on Linux), alongside local `backups/` and rotating `logs/`.
- **Exact network traffic RecordReport does make:**
  - **Authoritative DNS checking:** DNS-over-HTTPS queries to Cloudflare (`https://cloudflare-dns.com/dns-query`) or fallback Google (`https://dns.google/dns-query`) to discover authoritative nameservers cleanly, followed by direct authoritative UDP/TCP port 53 queries (`TXT`, `CNAME`, `NS`, `MX`, `A`, `AAAA`) for checked domains, SPF `include:`/`redirect=` chains, and DKIM selectors.
  - **Dead-zone / blocked port 53 handling:** If a nameserver times out on port 53, RecordReport sends one UDP probe query to `1.1.1.1:53`. If port 53 responds, it keeps using port 53 and falls back to DoH only for the unreachable domain; if port 53 appears blocked by the local network, it falls back cleanly to DoH for the remainder of that run.
  - **Reverse DNS for imported report IPs:** After importing DMARC reports, RecordReport resolves PTR names (and `ORG_NAME` context) locally in the background using the DNS resolver for up to **1,000 newly seen source IPs per upload** and caches the results locally so repeated uploads do not re-query them. Raw uploaded emails/XML files and report contents are never sent anywhere.
  - **Signed updates (optional, on by default):** At most once every 24 hours (and when you click **Check now** in **Settings → Updates**), RecordReport checks `https://github.com/nova-jb-dev/RecordReport/releases/latest/download/release-signed.json` over HTTPS, sending only `User-Agent: RecordReport` with zero user, client, domain, or PC data. **Updates are cryptographically signed (ECDSA P-256) and checked against public keys compiled into the app before they are downloaded or installed**, and the installer's SHA-256 checksum is verified twice before launch. Nothing is downloaded or installed without your click, portable copies only link to the GitHub release page, and daily checks can be switched off in **Settings**.

---

## Parser, Upload, and DNS Safety Limits

All security limits are enforced server-side in Go ([internal/limits/limits.go](internal/limits/limits.go)):

| Limit | Value | Purpose |
| --- | --- | --- |
| Files per upload batch | `5,000` files | Prevents batch resource exhaustion |
| Max single uploaded file | `25 MiB` | Bounds upload size per file |
| Max upload batch size | `1 GiB` | Bounds total batch memory/disk work |
| Max unpacked single XML entry | `50 MiB` | Rejects oversized decompressed payloads |
| Max unpacked bytes per uploaded file | `250 MiB` | Bounds multi-entry archives per file |
| Max archive compression ratio | `100:1` (once unpacked > `1 MiB`) | Zip/gzip bomb protection |
| Max ZIP entries / nesting / attachments | `5,000` entries / `4` levels / `500` attachments | Rejects deeply nested or bomb archives while reading bundled `.eml`/`.msg` emails |
| XML parser hardening | Depth limit `32`, `DOCTYPE` rejected (`false`), max `50,000` rows/report | Prevents XXE / billion-laughs / runaway XML |
| Max new reverse-DNS lookups per upload | `1,000` IPs | Bounds post-import PTR traffic |
| Max domains per bulk check / input file | `1,000` domains / `2 MiB` | Bounds bulk DNS check runs |
| DNS query concurrency | `1`–`50` (default `20`) | Respectful parallel authoritative querying |
| Max backup restore DB size | `512 MiB` | SQLite header + integrity verified before swap |
| Report housekeeping retention window | `30`–`3,650` days (`90`/`180`/`365` presets) | Automatic `VACUUM INTO` safety backup before pruning raw reports; preserves history & sender decisions |
| CSV export formula hardening | Leading `=`, `+`, `-`, `@`, `\t`, `\r` prefixed with `'` | Prevents spreadsheet formula injection (Estate, Client, Supplier, and Settings exports) |

### Supported DMARC Report Formats & Unfinished / Untested Areas

- **Formats:** `.xml`, `.xml.gz`, `.gz`, `.zip`, `.eml`, and classic Outlook `.msg` (OLE2 / MS-CFB), supporting both legacy **RFC 7489** and **RFC 9990** schemas.
- **Classic Outlook `.msg` status:** Automated tests and `cmd/genfixtures` cover synthetic OLE2 `.msg` builders cleanly, while **real Microsoft Outlook `.msg` exports and Outlook-to-window direct drag-and-drop have not yet been verified on Windows**.
- **Tested so far:** installing, updating and uninstalling have been tested on one Windows PC.
- **Not yet proven:** a real domain moving through every stage, reports from a wide range of email providers, DNS fallback on different networks, and the Linux desktop build.

---

## Building from Source (Clean Clone)

### Prerequisites

- **Go:** `1.27.5` or newer (`CGO_ENABLED=0` works for Windows `.exe` builds and offline backend work without a C compiler; `go test -race` needs a C compiler such as `gcc`)
- **Node.js & npm:** Node `24.x` (tested with `24.24.0`)
- **Wails CLI:** `wails3` `v3.2.0` (`go install github.com/wailsapp/wails/v3/cmd/wails3@v3.2.0`)
- **NSIS (`makensis`):** needed only to package the Windows installer `.exe` (e.g. `apt install nsis` on Debian/Ubuntu or NSIS 3 on Windows)
- **Linux desktop build only** (e.g. Fedora): `gcc`, `pkg-config`, `gtk4-devel`, `webkitgtk6.0-devel` at build time, plus `gtk4` and `webkitgtk6.0` at runtime.

### 1. Run Backend & Frontend Checks

```bash
go test -race ./cmd/... ./internal/...
cd frontend && npm ci && npm run check && npm test && npm run build && cd ..
```

### 2. Cross-Compile Windows Portable Binary & Per-User Installer (from Linux)

```bash
cd frontend && npm ci && npm run build && cd ..
wails3 generate syso -arch amd64 -icon build/windows/icon.ico -info build/windows/info.json -manifest build/windows/wails.exe.manifest -out recordreport_windows_amd64.syso
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags production -trimpath -ldflags "-w -s -H windowsgui" -o bin/RecordReport.exe .
makensis -DINFO_PRODUCTVERSION="$(tr -d '[:space:]' < internal/appinfo/VERSION)" -DARG_WAILS_AMD64_BINARY=../../../bin/RecordReport.exe build/windows/nsis/project.nsi
```

Outputs:
- `bin/RecordReport.exe`
- `bin/RecordReport-Setup.exe`

*(You can also run `task package:windows:nsis` if [Taskfile.yml](Taskfile.yml) / `task` is installed.)*

---

## Installing, Updating & Uninstalling on Windows

### Download
1. Download [**RecordReport-Setup.exe**](https://github.com/nova-jb-dev/RecordReport/releases/latest/download/RecordReport-Setup.exe). This link always gives you the newest version.
2. To check the file first, compare its SHA-256 with `SHA256SUMS.txt` on the [latest release page](https://github.com/nova-jb-dev/RecordReport/releases/latest). In PowerShell, run `Get-FileHash RecordReport-Setup.exe`.

### Install
- **Unsigned app warning:** Beta `.exe` and setup builds are not Authenticode-signed yet, so Microsoft Defender SmartScreen may show **"Windows protected your PC"**. Click *More info* -> *Run anyway* only after verifying you downloaded it from the link above (or built it yourself from source).
- **Run `RecordReport-Setup.exe`:**
  - Installs **per-user only** into `%LOCALAPPDATA%\Programs\RecordReport` — **no admin prompt**.
  - Adds a Start menu shortcut with the app icon and **does not start automatically with Windows**.
  - Checks for Microsoft Edge WebView2 Runtime; if missing, shows where to install it (`winget install Microsoft.EdgeWebView2Runtime`).

### Update
- **Installed copy (signed self-update):** When a signed release is published, RecordReport shows a green banner at the top of the window (and a subtle red dot on its Windows taskbar icon). Click **Download update** to download and verify the installer in the background while you keep working, then click **Update and restart** to update in place without touching your database or backups.
- **Portable copy or manual update:** Close RecordReport and run a newer `RecordReport-Setup.exe` (or replace `RecordReport.exe`). Your database and backups in `%LOCALAPPDATA%\RecordReport` are always preserved.

### Uninstall
- Open **Settings -> Apps -> Installed apps**, find **RecordReport**, and choose **Uninstall** (or run the Start menu / AppData uninstaller).
- Your local database and backups remain safely in `%LOCALAPPDATA%\RecordReport`, and the uninstaller tells you that folder path.

---

## Licence & Notices

- **RecordReport:** [MIT License](LICENSE) — `Copyright (c) 2026 Jake Brackley`
- **Third-Party Software Notices:** [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
