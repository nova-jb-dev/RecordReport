// Package domain cleans, normalises, deduplicates, and validates domain inputs.
package domain

import (
	"encoding/csv"
	"net/netip"
	"net/url"
	"strings"
	"unicode"

	"github.com/nova-jb-dev/RecordReport/internal/limits"
	"golang.org/x/net/idna"
)

// Entry is a cleaned, validated domain ready for checking.
type Entry struct {
	FQDN        string // Canonical lower-case ASCII/punycode, no trailing dot.
	DisplayName string // Lower-case Unicode display name (same as FQDN for ASCII).
}

// Rejected explains why an input token could not be used as a domain.
type Rejected struct {
	Raw    string
	Reason string
}

// ParseResult summarises cleaned domains, duplicates skipped, and rejected tokens.
type ParseResult struct {
	Domains         []Entry
	DuplicatesCount int
	Rejected        []Rejected
	Truncated       bool
}

// ParseInput cleans raw pasted text or CSV containing domains, URLs, or email addresses.
func ParseInput(raw string) ParseResult {
	var res ParseResult
	raw = strings.TrimPrefix(raw, "\uFEFF") // Strip UTF-8 BOM if present.
	if strings.TrimSpace(raw) == "" {
		return res
	}

	tokens := extractTokens(raw)
	seen := make(map[string]struct{}, len(tokens))

	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		entry, reason := CleanOne(tok)
		if reason != "" {
			res.Rejected = append(res.Rejected, Rejected{Raw: tok, Reason: reason})
			continue
		}
		if _, dup := seen[entry.FQDN]; dup {
			res.DuplicatesCount++
			continue
		}
		if len(res.Domains) >= limits.MaxDomainsPerBatch {
			res.Truncated = true
			continue
		}
		seen[entry.FQDN] = struct{}{}
		res.Domains = append(res.Domains, entry)
	}
	return res
}

func extractTokens(raw string) []string {
	var tokens []string
	// Process line by line so valid CSV rows work alongside whitespace/semicolon lists.
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for lineIdx, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.Contains(line, ",") && strings.Contains(line, "\"") {
			r := csv.NewReader(strings.NewReader(line))
			r.FieldsPerRecord = -1
			if fields, err := r.Read(); err == nil {
				for _, f := range fields {
					if isLikelyCSVHeader(lineIdx, f) {
						continue
					}
					tokens = append(tokens, splitLoose(f)...)
				}
				continue
			}
		}
		for _, part := range splitLoose(line) {
			if isLikelyCSVHeader(lineIdx, part) {
				continue
			}
			tokens = append(tokens, part)
		}
	}
	return tokens
}

func isLikelyCSVHeader(lineIdx int, cell string) bool {
	if lineIdx != 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(cell)) {
	case "domain", "domains", "domain name", "domain_name", "fqdn", "host", "hostname":
		return true
	default:
		return false
	}
}

func splitLoose(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	})
}

// CleanOne normalises a single domain, URL, or email address.
// Returns an empty reason string on success.
func CleanOne(raw string) (Entry, string) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'<>()[]`)
	s = strings.TrimSpace(s)
	if s == "" {
		return Entry{}, "empty value"
	}

	lower := strings.ToLower(s)
	lower = strings.TrimPrefix(lower, "mailto:")

	host := lower
	switch {
	case strings.Contains(lower, "://"):
		u, err := url.Parse(lower)
		if err != nil || u.Host == "" {
			return Entry{}, "invalid URL"
		}
		host = u.Hostname()
	case strings.Contains(lower, "@"):
		idx := strings.LastIndex(lower, "@")
		host = lower[idx+1:]
	default:
		if slash := strings.IndexAny(host, "/?#"); slash >= 0 {
			host = host[:slash]
		}
		// Reject bare IPv6 literals before stripping :port.
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			return Entry{}, "IP address, not a domain name"
		}
		if colon := strings.LastIndex(host, ":"); colon >= 0 {
			host = host[:colon]
		}
	}

	host = strings.TrimSpace(host)
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return Entry{}, "missing domain name"
	}

	if _, err := netip.ParseAddr(host); err == nil {
		return Entry{}, "IP address, not a domain name"
	}

	if strings.ContainsAny(host, " \t\r\n/\\@") {
		return Entry{}, "contains invalid characters"
	}

	// Convert internationalised domain name to punycode A-labels (RFC 5890).
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return Entry{}, "invalid international domain name"
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))

	if len(ascii) > limits.MaxDomainNameLength {
		return Entry{}, "domain name is longer than 253 characters"
	}

	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return Entry{}, "domain needs at least two parts (for example example.com)"
	}

	for _, lbl := range labels {
		if len(lbl) == 0 {
			return Entry{}, "contains an empty label (double dot)"
		}
		if len(lbl) > limits.MaxDNSLabelLength {
			return Entry{}, "a label is longer than 63 characters"
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return Entry{}, "label cannot start or end with a hyphen"
		}
		for i := 0; i < len(lbl); i++ {
			ch := lbl[i]
			valid := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-'
			if !valid {
				return Entry{}, "contains invalid characters"
			}
		}
	}

	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return Entry{}, "top-level domain cannot be all numbers"
	}

	display := ascii
	if uni, err := idna.Lookup.ToUnicode(ascii); err == nil && uni != "" {
		display = strings.ToLower(uni)
	}
	return Entry{FQDN: ascii, DisplayName: display}, ""
}
