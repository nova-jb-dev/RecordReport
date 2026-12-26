# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in RecordReport—such as an XML/archive parser bypass, XSS or CSP bypass, CSV formula injection, DNS parsing flaw, or path-handling bug—please report it privately by emailing:

**jake@brackley.dev**

Please include:
- A clear description of the issue and its impact
- Reproduction steps or a minimal proof-of-concept using invented domains/IPs (RFC 2606 / RFC 5737 / RFC 3849)
- The RecordReport version and operating system

Do not open public GitHub issues for undisclosed vulnerabilities.

## Security Model & Scope

- **Network activity:** RecordReport only makes DNS queries (direct authoritative DNS on port 53 and DNS-over-HTTPS to Cloudflare/Google for NS discovery, fallback, and post-import reverse lookups). It never accesses mailboxes, DNS provider APIs, cloud services, telemetry endpoints, or auto-update servers.
- **Untrusted input:** All DNS records, DMARC XML reports, `.gz`/`.zip` archives, `.eml`, and `.msg` files are treated as hostile. XML DOCTYPE declarations are rejected, decompression sizes and ratios are bounded in `internal/limits`, archive entries are never extracted to disk, and all external strings are rendered strictly as plain text.
- **WebView hardening:** RecordReport embeds no iframes (`frame-src 'none'`, `frame-ancestors 'none'`), loads no remote assets, and runs under a strict Content Security Policy without `'unsafe-inline'`.
