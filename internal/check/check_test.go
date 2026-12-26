package check

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/testutil/fakedns"
)

func genKey2048(t *testing.T) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestCheckOne_M365DetectionAndTimeoutNeverFails(t *testing.T) {
	srv, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns: %v", err)
	}
	defer srv.Close()

	for _, z := range []string{"northgate.example", "outlook.com", "onmicrosoft.com"} {
		srv.SetNS(z, "ns1.northgate.example", "ns2.northgate.example")
	}
	srv.SetA("ns1.northgate.example", "192.0.2.53")
	srv.SetA("ns2.northgate.example", "192.0.2.54")

	key := genKey2048(t)
	srv.SetMX("northgate.example", "northgate-example.mail.protection.outlook.com")
	srv.SetTXTString("northgate.example", "v=spf1 include:spf.protection.outlook.com -all")
	srv.SetTXTString("spf.protection.outlook.com", "v=spf1 ip4:192.0.2.0/24 -all")
	srv.SetCNAME("selector1._domainkey.northgate.example", "selector1-northgate-example._domainkey.northgate.onmicrosoft.com")
	srv.SetCNAME("selector2._domainkey.northgate.example", "selector2-northgate-example._domainkey.northgate.onmicrosoft.com")
	srv.SetTXTString("selector1-northgate-example._domainkey.northgate.onmicrosoft.com", "v=DKIM1; k=rsa; p="+key)
	srv.SetTXTString("selector2-northgate-example._domainkey.northgate.onmicrosoft.com", "v=DKIM1; k=rsa; p="+key)
	srv.SetTXTString("_dmarc.northgate.example", "v=DMARC1; p=reject; sp=reject; np=reject; rua=mailto:quarantine@northgate.example")

	client := dnsx.New(dnsx.Config{
		CloudflareDoHURL: srv.DoHURL(),
		GoogleDoHURL:     srv.DoHURL(),
		UDPTimeout:       150 * time.Millisecond,
		TCPDoHTimeout:    300 * time.Millisecond,
		Retries:          0,
		DirectAddrMapper: func(_ string, isTCP bool) string {
			if isTCP {
				return srv.TCPAddr()
			}
			return srv.UDPAddr()
		},
	})
	clk := clock.NewFake(time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), time.UTC)

	okRes := CheckOne(context.Background(), client, clk, DomainInput{DomainID: 1, FQDN: "northgate.example"})
	if okRes.OverallStatus != "pass" || !okRes.M365Detected {
		t.Fatalf("expected clean pass with M365Detected=true, got status=%s m365=%v findings=%+v", okRes.OverallStatus, okRes.M365Detected, okRes.Findings)
	}

	// Simulate SERVFAIL on _dmarc -> must return couldnt_check, NEVER fail.
	srv.Set("_dmarc.northgate.example", dns.TypeTXT, fakedns.Response{Rcode: dns.RcodeServerFailure})
	errRes := CheckOne(context.Background(), client, clk, DomainInput{DomainID: 1, FQDN: "northgate.example"})
	if errRes.OverallStatus != "couldnt_check" {
		t.Fatalf("expected couldnt_check on SERVFAIL (never fail), got %s", errRes.OverallStatus)
	}
}
