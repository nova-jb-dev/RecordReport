package ui

// Final review, second round (K1 to K3 and K5 to K8). Put this file in internal/ui.
// It uses helpers from final_review_test.go. All names and addresses are reserved for documentation.

import (
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func checkedM365(t *testing.T, spfValue string) DomainDetailDTO {
	t.Helper()
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	if spfValue == "" {
		e.dnsSrv.Delete(dom, dns.TypeTXT)
		e.dnsSrv.SetTXTString(dom, "some-other-txt-record")
	} else {
		e.dnsSrv.SetTXTString(dom, spfValue)
	}
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	d := e.mustDomain(t, sum.Results[0].DomainID)
	if d.SPFStatus != "fail" || !d.M365Effective {
		t.Fatalf("setup: SPF=%q M365=%v", d.SPFStatus, d.M365Effective)
	}
	return d
}

// K1: "v=spf1 -all" means nobody may send. It must never be offered to a domain that sends mail.
func TestFinal2_K1_MissingSPFNeverSuggestsBlockingAllMail(t *testing.T) {
	d := checkedM365(t, "")
	if !strings.Contains(d.SuggestedSPF, "include:spf.protection.outlook.com") {
		t.Errorf("Microsoft 365 domain with no SPF record is told to publish %q", d.SuggestedSPF)
	}
}

// K2: a suggestion that repeats the broken record is not a suggestion.
func TestFinal2_K2_BrokenSPFIsNotSuggestedBack(t *testing.T) {
	const broken = "v=spf1 ip4:300.1.1.1 include:spf.protection.outlook.com -all"
	d := checkedM365(t, broken)
	if strings.Contains(d.SuggestedSPF, "ip4:300.1.1.1") {
		t.Errorf("the suggested \"clean\" SPF record still has the fault: %q", d.SuggestedSPF)
	}
}

// K3: when the rebuild isn't possible yet, the out-of-date suggestion must not be shown.
func TestFinal2_K3_StaleReportAddressNotShownNextDay(t *testing.T) {
	e, id := readyDomain(t)
	e.dnsSrv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; sp=none; rua=mailto:dmarcreports@northgate.example")
	if _, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: "northgate.example"}); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(24 * time.Hour)
	if s := e.mustDomain(t, id).SavedSuggestion; s != nil && !strings.Contains(s.Value, "dmarcreports@northgate.example") {
		t.Errorf("live DNS now uses dmarcreports@, but the screen says to publish %q", s.Value)
	}
	d, err := e.dom.CheckDomainNow(id)
	if err != nil || d.SavedSuggestion == nil || !strings.Contains(d.SavedSuggestion.Value, "dmarcreports@northgate.example") {
		t.Errorf("a fresh check should bring back an up-to-date suggestion: %+v err=%v", d.SavedSuggestion, err)
	}
}

// nonMicrosoftDomain mirrors a real set-up: mail handled by another provider, a valid DMARC record,
// a valid DKIM key at the provider's selector, and a wildcard that revokes every other selector.
func nonMicrosoftDomain(t *testing.T) (*uiTestEnv, int64) {
	t.Helper()
	e := newUITestEnv(t)
	const dom = "workshop.example"
	for _, z := range []string{dom, "mailhost.example", "dns.example"} {
		e.dnsSrv.SetNS(z, "ns1.dns.example", "ns2.dns.example")
	}
	e.dnsSrv.SetA("ns1.dns.example", "192.0.2.53")
	e.dnsSrv.SetA("ns2.dns.example", "192.0.2.54")
	e.dnsSrv.SetMX(dom, "route1.mailhost.example")
	e.dnsSrv.SetTXTString(dom, "v=spf1 include:_spf.mailhost.example ~all")
	e.dnsSrv.SetTXTString("_spf.mailhost.example", "v=spf1 ip4:192.0.2.0/24 ~all")
	e.dnsSrv.SetTXTString("_dmarc."+dom, "v=DMARC1; p=quarantine; sp=quarantine; pct=100; rua=mailto:owner@"+dom+";")
	e.dnsSrv.SetTXTString("*._domainkey."+dom, "v=DKIM1; p=")
	e.dnsSrv.SetTXTString("mh2024-1._domainkey."+dom, "v=DKIM1; k=rsa; p="+e.key2048)
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	return e, sum.Results[0].DomainID
}

// K5a: a DMARC record that is not failing must not be offered for "repair".
func TestFinal2_K5a_ValidDMARCIsNotRepaired(t *testing.T) {
	e, id := nonMicrosoftDomain(t)
	d := e.mustDomain(t, id)
	if d.CurrentStage != "fix_records" || d.DMARCStatus == "fail" {
		t.Fatalf("setup: stage=%q DMARC=%q", d.CurrentStage, d.DMARCStatus)
	}
	if d.SavedSuggestion != nil {
		t.Errorf("only DKIM failed, but the screen asks for a DMARC repair: %q", d.SavedSuggestion.Value)
	}
}

// K5b: only parts that differ from the live record may be highlighted, on every visit.
func TestFinal2_K5b_HighlightsMatchLiveRecord(t *testing.T) {
	e, id := readyDomain(t)
	e.dnsSrv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; sp=quarantine; rua=mailto:quarantine@northgate.example")
	if _, err := e.dom.CheckDomainNow(id); err != nil {
		t.Fatal(err)
	}
	for visit := 1; visit <= 2; visit++ {
		s := e.mustDomain(t, id).SavedSuggestion
		if s == nil {
			t.Fatal("setup: no suggestion")
		}
		for _, p := range s.Parts {
			if want := p.Tag == "p"; p.Changed != want {
				t.Errorf("visit %d: %s highlighted=%v, want %v", visit, p.Raw, p.Changed, want)
			}
		}
	}
}

// K6: a wildcard answers for every selector, so it doesn't show that selector1 or selector2 exist.
func TestFinal2_K6_WildcardIsNotARevokedSelector(t *testing.T) {
	e, id := nonMicrosoftDomain(t)
	d := e.mustDomain(t, id)
	for _, f := range d.Findings {
		if f.Code == "dkim_revoked" {
			t.Errorf("wildcard reported as a revoked selector: %s %s", f.Message, f.ActionHint)
		}
		if f.Protocol == "dkim" && strings.Contains(f.ActionHint, "Copy the two exact CNAME values from Microsoft") {
			t.Errorf("Microsoft advice given to a domain that doesn't use Microsoft 365: %s", f.ActionHint)
		}
	}
	// Adding the real selector must make DKIM pass.
	if _, err := e.dom.AddCustomSelector(id, "mh2024-1"); err != nil {
		t.Fatal(err)
	}
	d, err := e.dom.CheckDomainNow(id)
	if err != nil || d.DKIMStatus == "fail" || d.CurrentStage != "quarantine" {
		t.Errorf("with the real selector: DKIM=%q stage=%q err=%v", d.DKIMStatus, d.CurrentStage, err)
	}
}

// K7: with no report address, nobody sends reports, so waiting for reports can never work.
// The next step must be a ready-made record that adds the address and leaves the policy alone.
func TestFinal2_K7_NoReportAddressSuggestsAddingOne(t *testing.T) {
	for _, policy := range []string{"none", "quarantine", "reject"} {
		t.Run(policy, func(t *testing.T) {
			e := newUITestEnv(t)
			const dom = "northgate.example"
			e.seedM365(dom, "v=DMARC1; p="+policy+";")
			sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
			if err != nil {
				t.Fatal(err)
			}
			id := sum.Results[0].DomainID
			d := e.mustDomain(t, id)
			stageBefore := d.CurrentStage

			db, err := e.dash.GetDashboard()
			if err != nil {
				t.Fatal(err)
			}
			if a := db.Domains[0].NextAction; strings.Contains(a, "Authorise") {
				t.Errorf("Dashboard says %q, but there is no address to authorise", a)
			}
			s := d.SavedSuggestion
			if s == nil {
				t.Fatal("no record offered to add a report address")
			}
			if !strings.Contains(s.Value, "p="+policy) || !strings.Contains(s.Value, "rua=mailto:quarantine@"+dom) {
				t.Errorf("want p=%s kept and the usual mailbox added, got %q", policy, s.Value)
			}

			e.clk.Advance(10 * 24 * time.Hour)
			e.dnsSrv.SetTXTString("_dmarc."+dom, s.Value)
			c, err := e.dom.ConfirmPublishedRecord(ConfirmPublishedRequest{DomainID: id, TargetStage: s.TargetStage, ExpectedValue: s.Value})
			if err != nil || !c.Confirmed {
				t.Fatalf("published record not confirmed: %+v err=%v", c, err)
			}
			d = e.mustDomain(t, id)
			wantStageAfter := stageBefore
			if policy == "none" {
				if stageBefore != "fix_records" {
					t.Errorf("p=none without rua should start in fix_records, got %s", stageBefore)
				}
				wantStageAfter = "monitor"
			}
			if d.CurrentStage != wantStageAfter {
				t.Errorf("after adding report address for p=%s: got stage %s, want %s (was %s)", policy, d.CurrentStage, wantStageAfter, stageBefore)
			}
			if d.MissingRUA {
				t.Errorf("expected MissingRUA=false after confirming report address")
			}
			if d.SavedSuggestion != nil {
				t.Errorf("still suggesting %q after it was confirmed", d.SavedSuggestion.Value)
			}
		})
	}
}

// K8: Microsoft leaves the second selector empty until the first key rotation. Both CNAMEs are already
// published here, so the app must not ask for them again.
func TestFinal2_K8_EmptySecondMicrosoftSelectorIsNormal(t *testing.T) {
	e := newUITestEnv(t)
	const dom = "northgate.example"
	e.seedM365(dom, "v=DMARC1; p=none; sp=none; rua=mailto:quarantine@"+dom)
	e.dnsSrv.Delete("selector2-northgate-example._domainkey.tenant.onmicrosoft.com", dns.TypeTXT)
	sum, err := e.chk.StartBulkCheck(StartBulkCheckRequest{RawInput: dom})
	if err != nil {
		t.Fatal(err)
	}
	d := e.mustDomain(t, sum.Results[0].DomainID)
	if d.DKIMStatus == "fail" {
		t.Fatalf("setup: DKIM=%q", d.DKIMStatus)
	}
	for _, f := range d.Findings {
		if f.Protocol == "dkim" && strings.Contains(f.ActionHint, "Publish both") {
			t.Errorf("both CNAME records exist, but the app says: %s", f.ActionHint)
		}
	}
}
