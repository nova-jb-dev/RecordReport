package export

import (
	"fmt"
	"strings"
)

// FormatDNSRequest formats a ticket-ready plain-text DNS change request using the exact
// Record Type / Host (with provider auto-fill hint) / Points to address layout.
func FormatDNSRequest(recordType, fullHost, domainFQDN, value string) string {
	recType := strings.ToUpper(strings.TrimSpace(recordType))
	if recType == "" {
		recType = "TXT"
	}
	host := cleanSingleLine(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fullHost)), "."))
	dom := cleanSingleLine(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domainFQDN)), "."))
	val := cleanSingleLine(strings.TrimSpace(value))

	hostLine := host
	if host != "" && dom != "" {
		switch {
		case host == dom:
			hostLine = fmt.Sprintf("%s (or @ if your provider auto fills)", host)
		case strings.HasSuffix(host, "."+dom):
			short := strings.TrimSuffix(host, "."+dom)
			if short != "" {
				hostLine = fmt.Sprintf("%s (or %s if your provider auto fills)", host, short)
			}
		}
	}

	return fmt.Sprintf("Record Type: %s\nHost: %s\nPoints to address: %s", recType, hostLine, val)
}

func cleanSingleLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
