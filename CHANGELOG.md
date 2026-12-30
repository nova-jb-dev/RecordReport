# Changelog

All notable changes to RecordReport are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-29

Workflow, supplier export, estate onboarding, and signed self-update release.

### Added
- **Signed in-app self-updating:** Daily (opt-out) and manual update checks against GitHub Releases verifying ECDSA P-256 signatures against compile-time embedded public keys (`update-keys.txt`) before parsing, double SHA-256 installer verification, slim green top update banner, anti-aliased Windows taskbar red-dot badge, two-click download and restart with never-lose-work guards, and silent NSIS `/UPDATE` in-place replacement (portable copies link straight to the GitHub release page).
- **Supplier report export on Reports:** Added an **Export report for supplier** bar at the bottom of **Reports** with **Export report (CSV)** and **Copy summary** (plain text), plus a persistent **Standard / Detailed** toggle switch (grouped table summary vs per-IP rows with reverse DNS).
- **Client DNS Host (`Provider`) & inline domain creation:** Added a separate **DNS Host** field for clients (migration `006_client_dns_host.sql`), shown as `Provider: <name>` in the client header and searchable in **Estate**, plus an optional **Domains** box directly inside **New client** to create and check domains in one step.
- **Estate bulk CSV/TXT import & template:** Moved file import to **Estate** (**Import file**) with a downloadable CSV template (`domain,client,dns_host,notes`) that automatically creates clients with DNS host and notes and assigns domains to them, alongside plain `.txt` domain list support.
- **Automated draft release workflow:** Added `.github/release-style.txt` (`draft`) and tag-only `.github/workflows/release.yml` to build and test `RecordReport.exe` and `RecordReport-Setup.exe` into draft GitHub Releases for manual offline signing.

### Changed
- **Removed the Check tab:** Consolidated domain onboarding into **Estate**, routed Dashboard's **Check domains** button to **Estate**, and replaced **Upload reports** buttons on **Dashboard**, **Estate**, and **Client** with **View reports** navigating to **Reports**.
- **Consistent installer filename:** Standardised the Windows installer output filename to `RecordReport-Setup.exe` across every release.
- **Updated User Guide & documentation:** Updated the built-in User Guide, README, and screenshots to match the `v0.1.1` workflow and transparently document signed update checks.

### Fixed
- **Upload summaries bleeding across tabs:** Stopped Reports upload summaries from appearing at the top of **Estate** and **Client** pages, and added **Dismiss all** on **Reports** when multiple summaries are shown.
- **Estate scroll position:** Restored your previous scroll position when returning to **Estate** from a client or domain page instead of jumping back to the top.

## [0.1.0] - 2026-12-26 (Beta)

First public beta of RecordReport desktop app (Go + Wails v3 + SQLite + Svelte 5).

### Added
- Initial release of RecordReport desktop app (Go + Wails v3 + SQLite + Svelte 5).
- Direct authoritative DNS checking (with DNS-over-HTTPS NS discovery and fallback) for SPF (RFC 7208), DKIM (RFC 6376), and DMARC (RFC 9989 / 9990 / 9991).
- Hostile-safe manual DMARC aggregate report importer (`.xml`, `.xml.gz`, `.gz`, `.zip`, `.eml`, `.msg`) supporting RFC 7489 and RFC 9990 schemas.
- Sender grouping, classification, forwarding detection, rename/merge/split, and post-import cached reverse DNS.
- Live-DNS stage tracking (`Fix records`, `Monitor`, `Quarantine`, `Reject`), 5-rule move-forward gate, next-record & rollback generation, live publication verification, and RFC 5545 `.ics` review scheduling.
- Local SQLite storage with WAL mode, migrations, pre-migration backups, manual backup/restore, and formula-safe CSV export.
