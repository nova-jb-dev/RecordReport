# Changelog

All notable changes to RecordReport are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-31

Missing-RUA visibility, Estate CSV/PDF and Client exports, ticket-ready DNS request copy, and Reports date windows & housekeeping.

### Added
- **Missing `rua` visual system & stage clarity:** Healthy monitoring domains (`p=none` with a valid `rua` and no other DMARC warnings) now display a calm sky-blue `👁 DMARC` badge (`Monitor`), while any domain with a valid DMARC record missing a usable `rua` (including parked domains) displays a compact burnt-orange `⊘ DMARC` badge (`No RUA`) and a burnt-orange **No reporting address (rua) set** callout banner on **Domain**.
- **Estate live stage counts & `Missing RUA` filter:** Added live domain counts to every option in the **Estate** **Stages** dropdown (`All stages (N)`, `Fix records (N)`, `Monitor (N)`, `Quarantine (N)`, `Reject (N)`, and `Missing RUA (N)`), updating dynamically with client and search filters.
- **Ticket-ready DNS change copy on Domain:** Added a **Copy DNS request** button alongside **Copy host** and **Copy value** on every suggested SPF, DMARC, external RUA auth, and rollback record box, copying a ready-to-paste `Record Type` / `Host` (with provider short-host auto-fill hint) / `Points to address` block.
- **Estate CSV & PDF export with filter-aware prompt:** Added an **Export estate** bar at the bottom of **Estate** (**Export CSV** and **Export PDF**, using pure-Go CGo-free PDF generation and formula-safe CSV) with granular status labels (`Pass`, `Monitor`, `No RUA`, `Warning`, `Review`, `Fail`, `Not needed`). When any filter is active, RecordReport prompts **Export with current filters?** (**Yes** vs **Export full estate**); when unfiltered, it exports the full estate directly.
- **Per-client status summary export:** Added an **Export client summary** bar at the bottom of **Client** with **Copy summary** (plain text) and **Export CSV** covering DNS host, domains, stages, granular record statuses, next review dates, and blockers.
- **Reports date-window filter & Settings housekeeping:** Added a rolling **30 days / 60 days / 90 days / All time** switcher on **Reports** (updating the coverage chart, sender counts, and supplier CSV/text exports while keeping the 5-rule move-forward gate on 30 days) and **Report housekeeping** in **Settings** to preview and prune older raw report rows after an automatic `VACUUM INTO` safety backup while preserving stage history, sender names/decisions, reviews, and confirmed report destinations.

### Changed
- **Non-parked `p=none` without `rua` stage rule:** Non-parked domains with `p=none` and no valid `rua` now start in **Fix records · No RUA** instead of counting as actively in **Monitor**, and advance cleanly into **Monitor** (with a 1-month review) once a valid `rua` is confirmed live in DNS.
- **Updated User Guide & screenshots:** Documented the new DMARC badge colours, Estate/Client exports, ticket-ready DNS copy, report date windows, and housekeeping in the built-in User Guide, README, and screenshots.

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
