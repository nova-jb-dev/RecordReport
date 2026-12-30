package domain

import (
	"bytes"
	"encoding/csv"
	"io"
	"strings"

	"github.com/nova-jb-dev/RecordReport/internal/limits"
)

// ImportRow represents one validated domain row from an imported CSV or plain-text file.
type ImportRow struct {
	FQDN        string
	DisplayName string
	ClientName  string
	DNSHost     string
	Notes       string
}

// ImportClientSpec summarises one distinct client referenced in a structured CSV file.
type ImportClientSpec struct {
	Name        string
	DNSHost     string
	Notes       string
	DomainCount int
}

// ImportFileResult holds parsed rows, distinct clients, duplicates, and rejected entries.
type ImportFileResult struct {
	Structured      bool
	Rows            []ImportRow
	Clients         []ImportClientSpec
	DuplicatesCount int
	Rejected        []Rejected
	Truncated       bool
}

// TemplateCSV returns a UTF-8 CSV template for importing domains together with clients,
// DNS hosts, and notes. Uses RFC 2606 example domains and invented sample clients only.
func TemplateCSV() string {
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	rows := [][]string{
		{"domain", "client", "dns_host", "notes"},
		{"example.com", "Northgate Motors", "Cloudflare", "Change window: Thursdays after 18:00"},
		{"mail.example.com", "Northgate Motors", "", ""},
		{"example.org", "Harbour Logistics", "Route 53", "Primary corporate domain"},
		{"example.net", "", "", ""},
	}
	for _, r := range rows {
		_ = cw.Write(r)
	}
	cw.Flush()
	return buf.String()
}

// ParseImportFile parses either a structured CSV file (with a header row containing a domain column
// and optional client / dns_host / notes columns) or a plain domain list (.txt / single-column .csv).
func ParseImportFile(raw string) ImportFileResult {
	raw = strings.TrimPrefix(raw, "\uFEFF")
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	if strings.TrimSpace(raw) == "" {
		return ImportFileResult{}
	}

	if res, ok := parseStructuredCSV(raw); ok {
		return res
	}

	plain := ParseInput(raw)
	rows := make([]ImportRow, 0, len(plain.Domains))
	for _, d := range plain.Domains {
		rows = append(rows, ImportRow{
			FQDN:        d.FQDN,
			DisplayName: d.DisplayName,
		})
	}
	return ImportFileResult{
		Structured:      false,
		Rows:            rows,
		DuplicatesCount: plain.DuplicatesCount,
		Rejected:        plain.Rejected,
		Truncated:       plain.Truncated,
	}
}

func parseStructuredCSV(raw string) (ImportFileResult, bool) {
	r := csv.NewReader(strings.NewReader(raw))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true

	var header []string
	for {
		rec, err := r.Read()
		if err == io.EOF {
			return ImportFileResult{}, false
		}
		if err != nil {
			return ImportFileResult{}, false
		}
		if rowAllBlank(rec) {
			continue
		}
		header = rec
		break
	}

	domCol, clientCol, dnsHostCol, notesCol := -1, -1, -1, -1
	for i, cell := range header {
		key := normaliseHeaderCell(cell)
		switch key {
		case "domain", "domains", "domain name", "domain_name", "fqdn", "host", "hostname":
			if domCol < 0 {
				domCol = i
			}
		case "client", "client name", "client_name", "company", "customer", "organisation", "organization": //nolint:misspell // Accept both UK and US CSV header spellings.
			if clientCol < 0 {
				clientCol = i
			}
		case "dns_host", "dns host", "dnshost", "dns provider", "dns_provider", "provider", "host provider", "registrar":
			if dnsHostCol < 0 {
				dnsHostCol = i
			}
		case "notes", "note", "client_notes", "client notes", "comments", "comment":
			if notesCol < 0 {
				notesCol = i
			}
		}
	}

	// Only treat as structured CSV when a domain column header is present AND either
	// at least one metadata column exists or there is only a single headered column.
	if domCol < 0 || (clientCol < 0 && dnsHostCol < 0 && notesCol < 0 && len(header) > 1) {
		return ImportFileResult{}, false
	}

	var res ImportFileResult
	res.Structured = true

	seenDomains := make(map[string]struct{})
	clientOrder := make([]string, 0)
	clientMap := make(map[string]*ImportClientSpec)

	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			res.Rejected = append(res.Rejected, Rejected{
				Raw:    "CSV row",
				Reason: "could not parse CSV row",
			})
			continue
		}
		if rowAllBlank(rec) {
			continue
		}

		rawDomain := cellAt(rec, domCol)
		if rawDomain == "" {
			res.Rejected = append(res.Rejected, Rejected{
				Raw:    strings.TrimSpace(strings.Join(rec, ", ")),
				Reason: "missing domain name",
			})
			continue
		}

		entry, reason := CleanOne(rawDomain)
		if reason != "" {
			res.Rejected = append(res.Rejected, Rejected{
				Raw:    rawDomain,
				Reason: reason,
			})
			continue
		}
		if _, dup := seenDomains[entry.FQDN]; dup {
			res.DuplicatesCount++
			continue
		}
		if len(res.Rows) >= limits.MaxDomainsPerBatch {
			res.Truncated = true
			continue
		}
		seenDomains[entry.FQDN] = struct{}{}

		clientName := ""
		if clientCol >= 0 {
			clientName = strings.TrimSpace(cellAt(rec, clientCol))
			if strings.EqualFold(clientName, "Unassigned") {
				clientName = ""
			}
		}
		dnsHost := ""
		if dnsHostCol >= 0 {
			dnsHost = strings.TrimSpace(cellAt(rec, dnsHostCol))
		}
		notes := ""
		if notesCol >= 0 {
			notes = strings.TrimSpace(cellAt(rec, notesCol))
		}

		if clientName != "" {
			key := strings.ToLower(clientName)
			spec, exists := clientMap[key]
			if !exists {
				spec = &ImportClientSpec{Name: clientName}
				clientMap[key] = spec
				clientOrder = append(clientOrder, key)
			}
			spec.DomainCount++
			if spec.DNSHost == "" && dnsHost != "" {
				spec.DNSHost = dnsHost
			}
			if spec.Notes == "" && notes != "" {
				spec.Notes = notes
			}
			// Normalise row client name to the first seen casing.
			clientName = spec.Name
		}

		res.Rows = append(res.Rows, ImportRow{
			FQDN:        entry.FQDN,
			DisplayName: entry.DisplayName,
			ClientName:  clientName,
			DNSHost:     dnsHost,
			Notes:       notes,
		})
	}

	res.Clients = make([]ImportClientSpec, 0, len(clientOrder))
	for _, key := range clientOrder {
		res.Clients = append(res.Clients, *clientMap[key])
	}
	return res, true
}

func normaliseHeaderCell(s string) string {
	s = strings.TrimPrefix(s, "\uFEFF")
	s = strings.TrimSpace(strings.ToLower(s))
	return s
}

func rowAllBlank(rec []string) bool {
	for _, c := range rec {
		if strings.TrimSpace(c) != "" {
			return false
		}
	}
	return true
}

func cellAt(rec []string, idx int) string {
	if idx < 0 || idx >= len(rec) {
		return ""
	}
	return strings.TrimSpace(rec[idx])
}
