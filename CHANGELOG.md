# Changelog

All notable changes to RecordReport are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-26 (Beta)

First public beta of RecordReport desktop app (Go + Wails v3 + SQLite + Svelte 5).

### Added
- Initial release of RecordReport desktop app (Go + Wails v3 + SQLite + Svelte 5).
- Direct authoritative DNS checking (with DNS-over-HTTPS NS discovery and fallback) for SPF (RFC 7208), DKIM (RFC 6376), and DMARC (RFC 9989 / 9990 / 9991).
- Hostile-safe manual DMARC aggregate report importer (`.xml`, `.xml.gz`, `.gz`, `.zip`, `.eml`, `.msg`) supporting RFC 7489 and RFC 9990 schemas.
- Sender grouping, classification, forwarding detection, rename/merge/split, and post-import cached reverse DNS.
- Live-DNS stage tracking (`Fix records`, `Monitor`, `Quarantine`, `Reject`), 5-rule move-forward gate, next-record & rollback generation, live publication verification, and RFC 5545 `.ics` review scheduling.
- Local SQLite storage with WAL mode, migrations, pre-migration backups, manual backup/restore, and formula-safe CSV export.
