// Package dnsx implements authoritative port-53 DNS lookups with DoH NS discovery and fallback.
// It never uses the operating system's local DNS resolver.
package dnsx

import (
	"context"
	"time"
)

// Route describes which DNS path answered a query.
type Route string

const (
	RouteDirect        Route = "direct"
	RouteDoHCloudflare Route = "doh_cloudflare"
	RouteDoHGoogle     Route = "doh_google"
)

// Outcome distinguishes authoritative DNS states cleanly so errors never become Fail.
type Outcome string

const (
	OutcomeOK            Outcome = "ok"
	OutcomeNXDOMAIN      Outcome = "nxdomain"
	OutcomeNODATA        Outcome = "nodata"
	OutcomeStillUpdating Outcome = "still_updating" // ≥2 authoritative NS disagreed
	OutcomeTempError     Outcome = "temp_error"     // Timeout, SERVFAIL, REFUSED -> "Couldn't check"
)

// RecordType wraps standard DNS query types without leaking miekg/dns outside dnsx.
type RecordType uint16

const (
	TypeA     RecordType = 1
	TypeNS    RecordType = 2
	TypeCNAME RecordType = 5
	TypePTR   RecordType = 12
	TypeMX    RecordType = 15
	TypeTXT   RecordType = 16
	TypeAAAA  RecordType = 28
)

// MXRecord represents one MX answer.
type MXRecord struct {
	Preference uint16
	Host       string // lower-case, no trailing dot
}

// Result is the normalised outcome of a DNS lookup.
type Result struct {
	Outcome         Outcome
	Route           Route
	CachedWarning   bool
	SingleNSWarning bool // True when ≥2 authoritative NS exist, a 3rd was tried if available, and only 1 answered
	SingleNSDetail  string
	TXTs            []string // Each TXT RR has its character-strings concatenated without spaces
	MXs             []MXRecord
	CNAMEs          []string // Chain of CNAME targets followed, lower-case no trailing dot
	IPs             []string
	PTRs            []string
	NSs             []string
	Detail          string
}

// Resolver defines the DNS lookup operations used by the SPF, DKIM, DMARC, and sender packages.
type Resolver interface {
	// QueryOwn queries at least two of the domain's authoritative nameservers directly on port 53
	// (discovering NS via DoH), falling back to DoH if port 53 is blocked.
	QueryOwn(ctx context.Context, name string, qtype RecordType) Result

	// QuerySingle queries one authoritative nameserver (or DoH fallback) — used for third-party SPF includes.
	QuerySingle(ctx context.Context, name string, qtype RecordType) Result

	// QueryDoH queries Cloudflare DoH then Google DoH directly (used for NS discovery & post-import FCrDNS).
	QueryDoH(ctx context.Context, name string, qtype RecordType) Result

	// ActiveRoute reports which DNS route is currently working.
	ActiveRoute() Route

	// ResetRunState clears per-run port-53 block detection so direct DNS is tried again on the next run (F5).
	ResetRunState()

	// TestRoute probes connectivity and reports the working DNS route.
	TestRoute(ctx context.Context) (Route, error)
}

// Config configures the dnsx Resolver (with hooks for offline fake-DNS testing).
type Config struct {
	CloudflareDoHURL string
	GoogleDoHURL     string
	UDPTimeout       time.Duration
	TCPDoHTimeout    time.Duration
	Retries          int
	// DirectAddrMapper maps an authoritative NS IP (e.g. "192.0.2.53") to a dial host:port.
	// In production nil maps ip -> net.JoinHostPort(ip, "53").
	// In tests it routes RFC 5737 glue IPs to loopback fake UDP/TCP servers.
	DirectAddrMapper func(ip string, isTCP bool) string
}
