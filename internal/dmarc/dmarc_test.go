package dmarc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/testutil/fakedns"
)

func newDMARCEnv(t *testing.T) (*fakedns.Server, *dnsx.Client) {
	t.Helper()
	srv, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns: %v", err)
	}
	t.Cleanup(srv.Close)

	for _, z := range []string{"example", "example.com", "example.co.uk", "co.uk", "uk", "northgate.example", "northgate-vans.example", "northgate-parts.example", "primary.example", "thirdparty.example"} {
		srv.SetNS(z, "ns1.primary.example", "ns2.primary.example")
	}
	srv.SetA("ns1.primary.example", "192.0.2.53")
	srv.SetA("ns2.primary.example", "192.0.2.54")

	client := dnsx.New(dnsx.Config{
		CloudflareDoHURL: srv.DoHURL(),
		GoogleDoHURL:     srv.DoHURL(),
		UDPTimeout:       200 * time.Millisecond,
		TCPDoHTimeout:    500 * time.Millisecond,
		Retries:          0,
		DirectAddrMapper: func(_ string, isTCP bool) string {
			if isTCP {
				return srv.TCPAddr()
			}
			return srv.UDPAddr()
		},
	})
	return srv, client
}

func TestDMARC_AllCoreRulesAndRemovedTags(t *testing.T) {
	srv, client := newDMARCEnv(t)
	srv.SetMX("northgate.example", "northgate-example.mail.protection.outlook.com")

	// Missing p with valid rua -> Monitor (p=none) + Warning (not Fail).
	srv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; rua=mailto:quarantine@northgate.example!10m")
	r1 := Check(context.Background(), client, "northgate.example", Options{})
	if r1.Status != "warn" || r1.EffectivePolicy != "none" {
		t.Fatalf("expected warn + p=none for missing p with valid rua, got status=%s pol=%s", r1.Status, r1.EffectivePolicy)
	}
	hasObsSize := false
	for _, f := range r1.Findings {
		if f.Code == "dmarc_obsolete_uri_size" {
			hasObsSize = true
		}
	}
	if !hasObsSize {
		t.Fatalf("expected dmarc_obsolete_uri_size note, got %+v", r1.Findings)
	}

	// Misspelt p=quarentine -> Fail (Section 5).
	srv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=quarentine; rua=mailto:quarantine@northgate.example")
	rBad := Check(context.Background(), client, "northgate.example", Options{})
	if rBad.Status != "fail" {
		t.Fatalf("expected fail on misspelt p=quarentine, got %s", rBad.Status)
	}

	// Valid reject with historic pct/rf/ri + t=y + weaker sp -> Warn + removed-tags Note.
	srv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=reject; sp=quarantine; t=y; pct=50; rf=afrf; ri=86400; rua=mailto:quarantine@northgate.example")
	rLegacy := Check(context.Background(), client, "northgate.example", Options{})
	if rLegacy.Status != "warn" {
		t.Fatalf("expected warn for t=y/pct<100/sp weaker, got %s", rLegacy.Status)
	}
	codes := map[string]bool{}
	for _, f := range rLegacy.Findings {
		codes[f.Code] = true
	}
	for _, want := range []string{"dmarc_sp_weaker", "dmarc_testing_mode", "dmarc_pct_below_100", "dmarc_removed_tags"} {
		if !codes[want] {
			t.Errorf("missing expected finding %q in %+v", want, rLegacy.Findings)
		}
	}

	// Multiple DMARC records -> Fail.
	srv.SetTXTString("_dmarc.northgate.example",
		"v=DMARC1; p=none; rua=mailto:quarantine@northgate.example",
		"v=DMARC1; p=reject; rua=mailto:quarantine@northgate.example",
	)
	rDup := Check(context.Background(), client, "northgate.example", Options{})
	if rDup.Status != "fail" {
		t.Fatalf("expected fail on multiple DMARC records, got %s", rDup.Status)
	}
}

func TestB7_InheritedSubdomainTreeWalkAndPSD(t *testing.T) {
	srv, client := newDMARCEnv(t)
	srv.SetMX("example.co.uk", "mail.example.co.uk")
	srv.SetMX("one.example.co.uk", "mail.one.example.co.uk")
	srv.SetTXTString("_dmarc.co.uk", "v=DMARC1; p=none; psd=y")
	srv.SetTXTString("_dmarc.example.co.uk", "v=DMARC1; p=reject; sp=quarantine; rua=mailto:quarantine@example.co.uk")

	// 1. Deep subdomain with >8 labels inherits from example.co.uk (1 label below psd=y co.uk) via bounded 8-query Tree Walk.
	sub := "a.b.c.d.e.f.g.h.one.example.co.uk"
	res := Check(context.Background(), client, sub, Options{})
	if !res.Inherited || res.ManagedByParent != "example.co.uk" {
		t.Fatalf("expected ManagedByParent=example.co.uk, got inherited=%v parent=%q", res.Inherited, res.ManagedByParent)
	}
	if res.EffectivePolicy != "quarantine" {
		t.Fatalf("expected inherited sp=quarantine, got %q", res.EffectivePolicy)
	}
	if res.OrgDomain != "example.co.uk" {
		t.Fatalf("expected OrgDomain=example.co.uk (one label below psd=y co.uk), got %q", res.OrgDomain)
	}

	// 2. Delegated org subdomain declaring psd=n (RFC 9989 §4.10.2 Rule 1 & §5.1.8).
	srv.SetTXTString("_dmarc.one.example.co.uk", "v=DMARC1; p=reject; sp=reject; psd=n; rua=mailto:quarantine@one.example.co.uk")
	resPSDN := Check(context.Background(), client, "mail.one.example.co.uk", Options{})
	if !resPSDN.Inherited || resPSDN.ManagedByParent != "one.example.co.uk" || resPSDN.OrgDomain != "one.example.co.uk" {
		t.Fatalf("expected ManagedByParent=OrgDomain=one.example.co.uk with psd=n, got %+v", resPSDN)
	}

	// 3. Direct subdomain with its own record below OrgDomain -> IsSubdomainOrg=true, not inherited.
	srv.SetMX("northgate.example", "mx.northgate.example")
	srv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@northgate.example")
	srv.SetTXTString("_dmarc.mail.northgate.example", "v=DMARC1; p=reject; rua=mailto:quarantine@northgate.example")
	ownSub := Check(context.Background(), client, "mail.northgate.example", Options{})
	if ownSub.Inherited || ownSub.ManagedByParent != "" {
		t.Fatalf("expected own record (not inherited), got %+v", ownSub)
	}
	if !ownSub.IsSubdomainOrg || ownSub.OrgDomain != "northgate.example" {
		t.Fatalf("expected IsSubdomainOrg=true OrgDomain=northgate.example, got %+v", ownSub)
	}
}

func TestDMARC_ExternalRUAAuthWildcardAndRFC4592Trap(t *testing.T) {
	srv, client := newDMARCEnv(t)
	srv.SetMX("primary.example", "mx.primary.example")
	srv.SetTXTString("_dmarc.primary.example", "v=DMARC1; p=reject; sp=reject; rua=mailto:quarantine@primary.example")

	// Wildcard on primary.example + explicit record for one.example.co.uk creates RFC 4592 ENT trap
	// for two.example.co.uk (and every other .uk domain!).
	srv.SetTXTString("*._report._dmarc.primary.example", "v=DMARC1")
	srv.SetTXTString("one.example.co.uk._report._dmarc.primary.example", "v=DMARC1")

	// 1. Direct authorised (.co.uk) -> Review until confirmed as same client.
	srv.SetTXTString("_dmarc.one.example.co.uk", "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@primary.example")
	rDirect := Check(context.Background(), client, "one.example.co.uk", Options{})
	if rDirect.Status != "rev" || !rDirect.RUAChecks[0].Authorised {
		t.Fatalf("expected authorised + review for unconfirmed shared client, got status=%s rua=%+v", rDirect.Status, rDirect.RUAChecks)
	}
	// Once confirmed -> ok!
	rConf := Check(context.Background(), client, "one.example.co.uk", Options{
		ConfirmedDestinations: []ConfirmedDest{{SourceOrgDomain: "one.example.co.uk", ReceivingDomain: "primary.example", Kind: "shared_client"}},
	})
	if rConf.Status != "ok" || !rConf.RUAAllReady {
		t.Fatalf("expected ok after shared-client confirmation, got status=%s ready=%v", rConf.Status, rConf.RUAAllReady)
	}

	// 2. Wildcard covers another TLD (.com) unaffected by .uk ENT -> authorised!
	srv.SetTXTString("_dmarc.other.example.com", "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@primary.example")
	rWild := Check(context.Background(), client, "other.example.com", Options{})
	if !rWild.RUAChecks[0].Authorised || !rWild.RUAChecks[0].WildcardExists {
		t.Fatalf("expected wildcard authorisation for .com domain, got %+v", rWild.RUAChecks[0])
	}

	// 3. RFC 4592 Wildcard trap: two.example.co.uk is blocked by ENT at uk/co.uk!
	srv.SetTXTString("_dmarc.two.example.co.uk", "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:quarantine@primary.example")
	rTrap := Check(context.Background(), client, "two.example.co.uk", Options{})
	if rTrap.Status != "warn" || rTrap.RUAChecks[0].Authorised || !rTrap.RUAChecks[0].WildcardTrap {
		t.Fatalf("expected RFC 4592 wildcard trap warning, got status=%s rua=%+v", rTrap.Status, rTrap.RUAChecks)
	}
	if rTrap.RUAChecks[0].SuggestedAuthHost != "two.example.co.uk._report._dmarc.primary.example" {
		t.Fatalf("unexpected SuggestedAuthHost: %q", rTrap.RUAChecks[0].SuggestedAuthHost)
	}

	// 4. Invalid cross-host rua override in _report._dmarc (RFC 9990 §4 Step 9) -> not authorised.
	srv.SetMX("thirdparty.example", "mx.thirdparty.example")
	srv.SetTXTString("northgate.example._report._dmarc.thirdparty.example", "v=DMARC1; rua=mailto:bad@other.example")
	srv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:reports@thirdparty.example")
	rOverride := Check(context.Background(), client, "northgate.example", Options{})
	if rOverride.Status != "warn" || rOverride.RUAChecks[0].Authorised || !strings.Contains(rOverride.RUAChecks[0].Reason, "RFC 9990") {
		t.Fatalf("expected RFC 9990 cross-host override warning, got %+v", rOverride.RUAChecks)
	}
}
