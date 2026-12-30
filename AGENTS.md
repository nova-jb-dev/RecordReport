# AGENTS.md

Guidelines for any AI agent or developer working in this repository.

## Architecture Rules

- Keep all checking, parsing, sender grouping, stage progression, review scheduling, export, and storage logic inside `internal/*` packages with **zero** imports of `github.com/wailsapp/wails/v3`.
- Only `main.go` and `internal/ui` may depend on Wails v3.
- Expose only the backend service methods the five screens need, and re-validate every input in Go.
- Never add mailbox access (Graph, IMAP, Exchange, Power Automate), DNS provider APIs, automatic DNS updates, accounts, cloud sync, telemetry, analytics, or crash reporting.
- The only non-DNS outbound network traffic permitted is the signed GitHub Releases self-update check and installer download against `https://github.com/nova-jb-dev/RecordReport` (sending only `User-Agent: RecordReport` with zero user, client, domain, or PC data, verifying ECDSA P-256 signatures against compile-time embedded `update-keys.txt` before parsing, and checking SHA-256 twice before running any installer).

## Safety & Privacy Rules

- **Never** commit real client or company names, domains, IP addresses, email addresses, reports, databases, backups, exports, or secrets.
- In code, tests, docs, fixtures, and screenshots, use only:
  - Domains: `example.com`, `example.net`, `example.org`, `*.example`, and `one.example.co.uk`-style names against a fake local DNS server only
  - IPs: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`
- Automated tests must **never** touch the live internet; use `internal/testutil/fakedns` and `httptest.Server`.
- Keep all parser, upload, XML, and DNS limits centralised in `internal/limits/limits.go`.
- Never render DNS, report, or email text as HTML (no `{@html}`, no `innerHTML`).
- Never embed `<iframe>` elements, never weaken CSP (`frame-src 'none'`, no `'unsafe-inline'`, no remote sources), and avoid Svelte transitions that inject `<style>` tags.

## Build & Test Commands

- **Remote safety:** Work exclusively against `https://github.com/nova-jb-dev/RecordReport-dev.git`; never push, branch, or tag `nova-jb-dev/RecordReport`.
- **Go unit & integration tests (offline, with race detector):** `GOMEMLIMIT=1200MiB go test -p 1 -race ./cmd/... ./internal/...`
- **Go static checks:** `go vet ./cmd/... ./internal/...`, `GOOS=windows CGO_ENABLED=0 go vet .`, and `GOMEMLIMIT=1200MiB golangci-lint run --concurrency=1 ./cmd/... ./internal/...` (plus `GOOS=windows CGO_ENABLED=0 golangci-lint run --concurrency=1 .`)
- **Go vulnerability scan:** `GOMEMLIMIT=1200MiB GODEBUG=http2client=0 timeout 60 govulncheck ./cmd/... ./internal/...`
- **Windows production app & installer build (CGo-free):** `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ...` + `makensis ...` (via `Taskfile.yml`), followed by `chmod +x bin/RecordReport.exe bin/RecordReport-Setup.exe` when building on Linux.
- **Frontend install & checks:** `cd frontend && npm ci && npm run check && npm test && npm audit`
- **Generated bindings:** Commit `frontend/bindings/` and keep them in sync with `internal/ui` Go services (`GOOS=windows CGO_ENABLED=0 wails3 generate bindings -ts -d frontend/bindings`).
