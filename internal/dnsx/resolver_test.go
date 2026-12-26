package dnsx

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/nova-jb-dev/RecordReport/internal/testutil/fakedns"
)

func setupTwoNS(t *testing.T) (*fakedns.Server, *fakedns.Server, *fakedns.Server, *fakedns.Server, *Client) {
	t.Helper()
	dohCF, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns dohCF: %v", err)
	}
	t.Cleanup(dohCF.Close)

	dohGoogle, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns dohGoogle: %v", err)
	}
	t.Cleanup(dohGoogle.Close)

	ns1, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns ns1: %v", err)
	}
	t.Cleanup(ns1.Close)

	ns2, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns ns2: %v", err)
	}
	t.Cleanup(ns2.Close)

	for _, d := range []*fakedns.Server{dohCF, dohGoogle} {
		d.SetNS("northgate.example", "ns1.northgate.example", "ns2.northgate.example")
		d.SetA("ns1.northgate.example", "192.0.2.53")
		d.SetA("ns2.northgate.example", "192.0.2.54")
	}

	client := New(Config{
		CloudflareDoHURL: dohCF.DoHURL(),
		GoogleDoHURL:     dohGoogle.DoHURL(),
		UDPTimeout:       200 * time.Millisecond,
		TCPDoHTimeout:    500 * time.Millisecond,
		Retries:          1,
		DirectAddrMapper: func(ip string, isTCP bool) string {
			switch ip {
			case "192.0.2.53":
				if isTCP {
					return ns1.TCPAddr()
				}
				return ns1.UDPAddr()
			case "192.0.2.54":
				if isTCP {
					return ns2.TCPAddr()
				}
				return ns2.UDPAddr()
			default:
				return "127.0.0.1:1"
			}
		},
	})
	return dohCF, dohGoogle, ns1, ns2, client
}

func TestDirectTwoNSAgreementAndMultiStringTXT(t *testing.T) {
	_, _, ns1, ns2, client := setupTwoNS(t)

	// Split TXT string across multiple chunks (must concatenate with NO added spaces).
	ns1.SetTXT("northgate.example", []string{"v=spf1 include:spf.", "protection.outlook.com -all"})
	ns2.SetTXT("northgate.example", []string{"v=spf1 include:spf.protection.outlook.com -all"})

	res := client.QueryOwn(context.Background(), "northgate.example", TypeTXT)
	if res.Outcome != OutcomeOK {
		t.Fatalf("expected OutcomeOK, got %s (%s)", res.Outcome, res.Detail)
	}
	if res.Route != RouteDirect || res.CachedWarning {
		t.Fatalf("expected direct route without cached warning, got route=%s cached=%v", res.Route, res.CachedWarning)
	}
	if len(res.TXTs) != 1 || res.TXTs[0] != "v=spf1 include:spf.protection.outlook.com -all" {
		t.Fatalf("unexpected TXT: %+v", res.TXTs)
	}
}

func TestTwoNSDisagreementReturnsStillUpdating(t *testing.T) {
	_, _, ns1, ns2, client := setupTwoNS(t)

	ns1.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=none; rua=mailto:quarantine@northgate.example")
	ns2.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=quarantine; rua=mailto:quarantine@northgate.example")

	res := client.QueryOwn(context.Background(), "_dmarc.northgate.example", TypeTXT)
	if res.Outcome != OutcomeStillUpdating {
		t.Fatalf("expected OutcomeStillUpdating when NS disagree, got %s", res.Outcome)
	}
}

func TestUDPTruncationFallsBackToTCP(t *testing.T) {
	_, _, ns1, ns2, client := setupTwoNS(t)

	txtRR := &dns.TXT{
		Hdr: dns.RR_Header{Name: "northgate.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
		Txt: []string{"v=spf1 ip4:192.0.2.0/24 -all"},
	}
	ns1.Set("northgate.example", dns.TypeTXT, fakedns.Response{Rcode: dns.RcodeSuccess, Answers: []dns.RR{txtRR}, TruncateOnUDP: true})
	ns2.Set("northgate.example", dns.TypeTXT, fakedns.Response{Rcode: dns.RcodeSuccess, Answers: []dns.RR{txtRR}, TruncateOnUDP: true})

	res := client.QueryOwn(context.Background(), "northgate.example", TypeTXT)
	if res.Outcome != OutcomeOK || len(res.TXTs) != 1 {
		t.Fatalf("expected TCP retry success after truncation, got %+v", res)
	}
}

func TestPort53BlockedFallsBackToCloudflareThenGoogleDoH(t *testing.T) {
	dohCF, dohGoogle, ns1, ns2, client := setupTwoNS(t)

	ns1.SetDropAll(true)
	ns2.SetDropAll(true)
	dohCF.SetTXTString("northgate.example", "v=spf1 -all")
	dohGoogle.SetTXTString("northgate.example", "v=spf1 -all")

	res := client.QueryOwn(context.Background(), "northgate.example", TypeTXT)
	if res.Outcome != OutcomeOK || res.Route != RouteDoHCloudflare || !res.CachedWarning {
		t.Fatalf("expected Cloudflare DoH fallback with cached warning, got %+v", res)
	}

	// Now fail Cloudflare DoH -> must fall back to Google DoH.
	dohCF.SetDoHStatus(503)
	res2 := client.QueryOwn(context.Background(), "northgate.example", TypeTXT)
	if res2.Outcome != OutcomeOK || res2.Route != RouteDoHGoogle || !res2.CachedWarning {
		t.Fatalf("expected Google DoH fallback with cached warning, got %+v", res2)
	}
}

func TestNXDOMAINvsNODATAvsSERVFAIL(t *testing.T) {
	_, _, ns1, ns2, client := setupTwoNS(t)

	// Name exists with A record, no TXT -> NODATA.
	ns1.SetA("exists.northgate.example", "192.0.2.10")
	ns2.SetA("exists.northgate.example", "192.0.2.10")
	nodata := client.QueryOwn(context.Background(), "exists.northgate.example", TypeTXT)
	if nodata.Outcome != OutcomeNODATA {
		t.Fatalf("expected OutcomeNODATA, got %s", nodata.Outcome)
	}

	// Name does not exist -> NXDOMAIN.
	nx := client.QueryOwn(context.Background(), "missing.northgate.example", TypeTXT)
	if nx.Outcome != OutcomeNXDOMAIN {
		t.Fatalf("expected OutcomeNXDOMAIN, got %s", nx.Outcome)
	}

	// SERVFAIL -> TempError ("Couldn't check"), never Fail.
	ns1.Set("broken.northgate.example", dns.TypeTXT, fakedns.Response{Rcode: dns.RcodeServerFailure})
	ns2.Set("broken.northgate.example", dns.TypeTXT, fakedns.Response{Rcode: dns.RcodeServerFailure})
	sf := client.QueryOwn(context.Background(), "broken.northgate.example", TypeTXT)
	if sf.Outcome != OutcomeTempError {
		t.Fatalf("expected OutcomeTempError on SERVFAIL, got %s", sf.Outcome)
	}
}

func TestCrossZoneCNAMEFollowing(t *testing.T) {
	dohCF, dohGoogle, ns1, ns2, client := setupTwoNS(t)

	// Target zone on ns1/ns2 as well.
	for _, d := range []*fakedns.Server{dohCF, dohGoogle} {
		d.SetNS("dkim-host.example", "ns1.northgate.example", "ns2.northgate.example")
	}
	ns1.SetCNAME("selector1._domainkey.northgate.example", "selector1-northgate-example._domainkey.dkim-host.example")
	ns2.SetCNAME("selector1._domainkey.northgate.example", "selector1-northgate-example._domainkey.dkim-host.example")
	ns1.SetTXTString("selector1-northgate-example._domainkey.dkim-host.example", "v=DKIM1; k=rsa; p=MIIBIjAN")
	ns2.SetTXTString("selector1-northgate-example._domainkey.dkim-host.example", "v=DKIM1; k=rsa; p=MIIBIjAN")

	res := client.QueryOwn(context.Background(), "selector1._domainkey.northgate.example", TypeTXT)
	if res.Outcome != OutcomeOK || len(res.TXTs) != 1 || len(res.CNAMEs) != 1 {
		t.Fatalf("expected cross-zone CNAME resolution, got %+v", res)
	}
	if res.CNAMEs[0] != "selector1-northgate-example._domainkey.dkim-host.example" {
		t.Fatalf("unexpected CNAME chain: %+v", res.CNAMEs)
	}
}

func TestF5_Port53BlockedResetOnNextRun(t *testing.T) {
	dohCF, _, ns1, ns2, client := setupTwoNS(t)
	ns1.SetTXTString("northgate.example", "v=spf1 -all")
	ns2.SetTXTString("northgate.example", "v=spf1 -all")
	dohCF.SetTXTString("northgate.example", "v=spf1 -all")

	// Block port 53 -> first query marks port 53 blocked for the run.
	ns1.SetDropAll(true)
	ns2.SetDropAll(true)
	res1 := client.QueryOwn(context.Background(), "northgate.example", TypeTXT)
	if res1.Outcome != OutcomeOK || !res1.CachedWarning || !client.IsPort53Blocked() {
		t.Fatalf("expected port 53 marked blocked and DoH fallback, got res=%+v blocked=%v", res1, client.IsPort53Blocked())
	}

	// Re-open port 53 while still in the same run -> still uses DoH without hitting port 53.
	ns1.SetDropAll(false)
	ns2.SetDropAll(false)
	resSameRun := client.QueryOwn(context.Background(), "northgate.example", TypeTXT)
	if resSameRun.Route == RouteDirect {
		t.Fatalf("expected DoH remembered during the same run, got %s", resSameRun.Route)
	}

	// Start of next run (ResetRunState) -> tries port 53 again and succeeds directly!
	client.ResetRunState()
	resNextRun := client.QueryOwn(context.Background(), "northgate.example", TypeTXT)
	if resNextRun.Outcome != OutcomeOK || resNextRun.Route != RouteDirect || resNextRun.CachedWarning {
		t.Fatalf("expected direct port 53 restored on next run after ResetRunState, got %+v", resNextRun)
	}
}

func TestSingleNSFallbackTriesThirdAndWarnsIfOnlyOneAnswers(t *testing.T) {
	doh, err := fakedns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer doh.Close()
	ns1, err := fakedns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer ns1.Close()
	ns2, err := fakedns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer ns2.Close()
	ns3, err := fakedns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer ns3.Close()

	doh.SetNS("northgate.example", "ns1.northgate.example", "ns2.northgate.example", "ns3.northgate.example")
	doh.SetA("ns1.northgate.example", "192.0.2.51")
	doh.SetA("ns2.northgate.example", "192.0.2.52")
	doh.SetA("ns3.northgate.example", "192.0.2.53")

	ns1.SetTXTString("northgate.example", "v=spf1 -all")
	ns2.SetDropAll(true) // NS #2 fails to answer
	ns3.SetTXTString("northgate.example", "v=spf1 -all")

	client := New(Config{
		CloudflareDoHURL: doh.DoHURL(),
		GoogleDoHURL:     doh.DoHURL(),
		UDPTimeout:       120 * time.Millisecond,
		TCPDoHTimeout:    300 * time.Millisecond,
		Retries:          0,
		DirectAddrMapper: func(ip string, isTCP bool) string {
			switch ip {
			case "192.0.2.51":
				if isTCP {
					return ns1.TCPAddr()
				}
				return ns1.UDPAddr()
			case "192.0.2.52":
				if isTCP {
					return ns2.TCPAddr()
				}
				return ns2.UDPAddr()
			case "192.0.2.53":
				if isTCP {
					return ns3.TCPAddr()
				}
				return ns3.UDPAddr()
			default:
				return "127.0.0.1:1"
			}
		},
	})

	// Case 1: NS1 answers, NS2 times out -> MUST try NS3, get 2 agreeing answers, SingleNSWarning=false!
	resTwo := client.QueryOwn(context.Background(), "northgate.example", TypeTXT)
	if resTwo.Outcome != OutcomeOK || resTwo.SingleNSWarning {
		t.Fatalf("expected 3rd NS fallback to achieve 2-NS agreement with no warning, got %+v", resTwo)
	}
	if len(ns3.Queries()) == 0 {
		t.Fatal("expected 3rd nameserver (ns3) to be queried when ns2 failed")
	}

	// Case 2: NS3 also drops packets -> only 1 of 3 answered -> OutcomeOK with SingleNSWarning=true!
	ns3.SetDropAll(true)
	resOne := client.QueryOwn(context.Background(), "northgate.example", TypeTXT)
	if resOne.Outcome != OutcomeOK || !resOne.SingleNSWarning || resOne.SingleNSDetail == "" {
		t.Fatalf("expected OutcomeOK with SingleNSWarning note when only 1 of 3 NS answered, got %+v", resOne)
	}
}

func TestH2_ProbePort53OpenAcrossDeadZonesAndSingleDeadDomain(t *testing.T) {
	doh, err := fakedns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer doh.Close()
	healthyNS, err := fakedns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer healthyNS.Close()
	deadNS, err := fakedns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer deadNS.Close()
	deadNS.SetDropAll(true)

	probeSrv, err := fakedns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer probeSrv.Close()
	// Returning REFUSED still counts as an open port 53 reply ("Any reply, even an error, means it is open").
	probeSrv.Set(".", dns.TypeNS, fakedns.Response{Rcode: dns.RcodeRefused})

	for _, z := range []string{"dead1.example", "dead2.example", "dead3.example"} {
		doh.SetNS(z, "ns1."+z, "ns2."+z)
		doh.SetA("ns1."+z, "192.0.2.61")
		doh.SetA("ns2."+z, "192.0.2.62")
		doh.SetTXTString(z, "v=spf1 -all")
	}
	doh.SetNS("healthy.example", "ns1.healthy.example", "ns2.healthy.example")
	doh.SetA("ns1.healthy.example", "192.0.2.53")
	doh.SetA("ns2.healthy.example", "192.0.2.54")
	healthyNS.SetTXTString("healthy.example", "v=spf1 -all")

	client := New(Config{
		CloudflareDoHURL: doh.DoHURL(),
		GoogleDoHURL:     doh.DoHURL(),
		UDPTimeout:       100 * time.Millisecond,
		TCPDoHTimeout:    250 * time.Millisecond,
		Retries:          0,
		DirectAddrMapper: func(ip string, isTCP bool) string {
			switch ip {
			case "1.1.1.1":
				return probeSrv.UDPAddr()
			case "192.0.2.53", "192.0.2.54":
				if isTCP {
					return healthyNS.TCPAddr()
				}
				return healthyNS.UDPAddr()
			case "192.0.2.61":
				return deadNS.UDPAddr()
			case "192.0.2.62":
				return healthyNS.UDPAddr()
			default:
				return "127.0.0.1:1"
			}
		},
	})

	// Way 1: 3 distinct zones each have a dead NS (recordPort53Timeout threshold = 3).
	// Probe to 1.1.1.1 gets REFUSED -> port 53 is open -> must NOT mark port53Blocked!
	for _, z := range []string{"dead1.example", "dead2.example", "dead3.example"} {
		_ = client.QueryOwn(context.Background(), z, TypeTXT)
	}
	if client.IsPort53Blocked() {
		t.Fatal("port 53 should not be marked blocked when 1.1.1.1 responds")
	}

	// Way 2: A domain where ALL NS drop packets (192.0.2.61 on both NS) -> falls back to DoH for that domain only.
	doh.SetNS("alldead.example", "ns1.alldead.example", "ns2.alldead.example")
	doh.SetA("ns1.alldead.example", "192.0.2.61")
	doh.SetA("ns2.alldead.example", "192.0.2.61")
	doh.SetTXTString("alldead.example", "v=spf1 -all")
	deadRes := client.QueryOwn(context.Background(), "alldead.example", TypeTXT)
	if deadRes.Outcome != OutcomeOK || !deadRes.CachedWarning || deadRes.Route != RouteDoHCloudflare {
		t.Fatalf("expected DoH fallback for dead domain only, got %+v", deadRes)
	}
	if client.IsPort53Blocked() {
		t.Fatal("port 53 must remain unblocked after single dead domain when 1.1.1.1 responds")
	}

	healthyRes := client.QueryOwn(context.Background(), "healthy.example", TypeTXT)
	if healthyRes.Outcome != OutcomeOK || healthyRes.Route != RouteDirect || healthyRes.CachedWarning {
		t.Fatalf("healthy domain should still use direct port 53, got %+v", healthyRes)
	}
}
