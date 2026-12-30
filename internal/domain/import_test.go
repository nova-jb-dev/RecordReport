package domain

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nova-jb-dev/RecordReport/internal/limits"
)

func TestTemplateCSVRoundTripsCleanly(t *testing.T) {
	tpl := TemplateCSV()
	res := ParseImportFile(tpl)
	if !res.Structured {
		t.Fatal("expected TemplateCSV to parse as structured CSV")
	}
	if len(res.Rejected) != 0 {
		t.Fatalf("expected 0 rejected rows in TemplateCSV, got %+v", res.Rejected)
	}
	if len(res.Rows) != 4 {
		t.Fatalf("expected 4 rows in TemplateCSV, got %d", len(res.Rows))
	}
	if len(res.Clients) != 2 {
		t.Fatalf("expected 2 distinct clients in TemplateCSV, got %d: %+v", len(res.Clients), res.Clients)
	}
	if res.Clients[0].Name != "Northgate Motors" || res.Clients[0].DNSHost != "Cloudflare" || res.Clients[0].DomainCount != 2 {
		t.Fatalf("unexpected first client spec: %+v", res.Clients[0])
	}
	if res.Clients[1].Name != "Harbour Logistics" || res.Clients[1].DNSHost != "Route 53" || res.Clients[1].DomainCount != 1 {
		t.Fatalf("unexpected second client spec: %+v", res.Clients[1])
	}
	if res.Rows[3].FQDN != "example.net" || res.Rows[3].ClientName != "" {
		t.Fatalf("expected blank-client example.net row, got %+v", res.Rows[3])
	}
}

func TestParseImportFileStructuredBOMAndAliases(t *testing.T) {
	raw := "\uFEFFfqdn,company,provider,comments\r\n" +
		"https://Example.COM/login,Northgate Motors,Cloudflare,\"Line 1\r\nLine 2\"\r\n" +
		"mail.example.com,northgate motors,Ignored Second Host,Ignored Second Note\r\n" +
		"example.com,Northgate Motors,,\r\n" +
		"example.org,Unassigned,ShouldIgnore,\r\n" +
		"not a domain,Harbour Dental,DNS Made Easy,Note\r\n"

	res := ParseImportFile(raw)
	if !res.Structured {
		t.Fatal("expected structured=true")
	}
	if res.DuplicatesCount != 1 {
		t.Fatalf("DuplicatesCount = %d, want 1", res.DuplicatesCount)
	}
	if len(res.Rejected) != 1 {
		t.Fatalf("Rejected = %+v, want 1", res.Rejected)
	}
	if len(res.Rows) != 3 {
		t.Fatalf("Rows = %+v, want 3", res.Rows)
	}
	if len(res.Clients) != 1 {
		t.Fatalf("Clients = %+v, want 1", res.Clients)
	}
	c := res.Clients[0]
	if c.Name != "Northgate Motors" || c.DNSHost != "Cloudflare" || c.DomainCount != 2 {
		t.Fatalf("client spec mismatch: %+v", c)
	}
	if !strings.Contains(c.Notes, "Line 1") || !strings.Contains(c.Notes, "Line 2") {
		t.Fatalf("expected multiline notes preserved, got %q", c.Notes)
	}
	// Reserved Unassigned maps to blank clientName so it routes to built-in Unassigned.
	if res.Rows[2].FQDN != "example.org" || res.Rows[2].ClientName != "" {
		t.Fatalf("expected Unassigned row to normalise to blank clientName, got %+v", res.Rows[2])
	}
}

func TestParseImportFilePlainTextFallback(t *testing.T) {
	raw := "example.com\nmail.example.org, sub.example.net\ninvalid_domain\n"
	res := ParseImportFile(raw)
	if res.Structured {
		t.Fatal("expected plain text list to set structured=false")
	}
	if len(res.Rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(res.Rows))
	}
	if len(res.Clients) != 0 {
		t.Fatalf("expected 0 clients for plain list, got %+v", res.Clients)
	}
	if len(res.Rejected) != 1 {
		t.Fatalf("expected 1 rejected token, got %+v", res.Rejected)
	}
}

func TestParseImportFileTruncatesAtLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("domain,client,dns_host,notes\n")
	for i := 0; i < limits.MaxDomainsPerBatch+15; i++ {
		_, _ = fmt.Fprintf(&b, "d%d.example,Bulk Client,Cloudflare,Note\n", i)
	}
	res := ParseImportFile(b.String())
	if !res.Truncated {
		t.Fatal("expected Truncated=true when exceeding MaxDomainsPerBatch")
	}
	if len(res.Rows) != limits.MaxDomainsPerBatch {
		t.Fatalf("got %d rows, want %d", len(res.Rows), limits.MaxDomainsPerBatch)
	}
}
