package domain

import "testing"

func TestParseInputCleaning(t *testing.T) {
	raw := `domain
  Northgate.EXAMPLE.,  https://www.harbourdental.example:443/contact?x=1
user@fernhill.example; mailto:admin@millroad.example
"café.example", northgate.example
192.0.2.10, localhost, bad..example, -bad.example, a.123
`
	res := ParseInput(raw)
	wantFQDNs := []string{
		"northgate.example",
		"www.harbourdental.example",
		"fernhill.example",
		"millroad.example",
		"xn--caf-dma.example",
	}
	if len(res.Domains) != len(wantFQDNs) {
		t.Fatalf("got %d domains (%+v), want %d (%v)", len(res.Domains), res.Domains, len(wantFQDNs), wantFQDNs)
	}
	for i, w := range wantFQDNs {
		if res.Domains[i].FQDN != w {
			t.Errorf("domain[%d] = %q, want %q", i, res.Domains[i].FQDN, w)
		}
	}
	if res.Domains[4].DisplayName != "café.example" {
		t.Errorf("expected unicode display name café.example, got %q", res.Domains[4].DisplayName)
	}
	if res.DuplicatesCount != 1 {
		t.Errorf("DuplicatesCount = %d, want 1", res.DuplicatesCount)
	}
	if len(res.Rejected) != 5 {
		t.Errorf("Rejected = %+v, want 5 rejected entries", res.Rejected)
	}
}
