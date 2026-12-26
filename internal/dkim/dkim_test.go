package dkim

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/testutil/fakedns"
)

func genRSAKeyBase64(t *testing.T, bits int) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("GenerateKey(%d): %v", bits, err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func newDKIMEnv(t *testing.T) (*fakedns.Server, *dnsx.Client) {
	t.Helper()
	srv, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns: %v", err)
	}
	t.Cleanup(srv.Close)

	for _, z := range []string{"northgate.example", "onmicrosoft.com", "dkim.mail.microsoft"} {
		srv.SetNS(z, "ns1.northgate.example", "ns2.northgate.example")
	}
	srv.SetA("ns1.northgate.example", "192.0.2.53")
	srv.SetA("ns2.northgate.example", "192.0.2.54")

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

func TestDKIM_BothMicrosoftFormatsAndSingleSelectorNote(t *testing.T) {
	srv, client := newDKIMEnv(t)
	key2048 := genRSAKeyBase64(t, 2048)

	// Legacy .onmicrosoft.com format on selector1, new .dkim.mail.microsoft format on selector2.
	legacyTarget := "selector1-northgate-example._domainkey.northgate.onmicrosoft.com"
	newTarget := "selector2-northgate-example._domainkey.northgate.n-v1.dkim.mail.microsoft"

	srv.SetCNAME("selector1._domainkey.northgate.example", legacyTarget)
	srv.SetCNAME("selector2._domainkey.northgate.example", newTarget)
	srv.SetTXTString(legacyTarget, "v=DKIM1; k=rsa; p="+key2048)
	srv.SetTXTString(newTarget, "v=DKIM1; k=rsa; p="+key2048)

	res := Check(context.Background(), client, "northgate.example", Options{})
	if res.Status != "ok" || !res.HasMicrosoftCNAME || len(res.Findings) != 0 {
		t.Fatalf("expected clean ok with both MS formats, got status=%s ms=%v findings=%+v", res.Status, res.HasMicrosoftCNAME, res.Findings)
	}
	if res.Selectors[0].MicrosoftFormat != "legacy" || res.Selectors[1].MicrosoftFormat != "new" {
		t.Fatalf("unexpected MS formats: %+v", res.Selectors)
	}
	if res.DetailNote != PublishNotSigningNote {
		t.Fatalf("missing publish-vs-signing note")
	}

	// Remove selector2 key -> still passes with single-selector note.
	srv.Delete(newTarget, 16)
	resSingle := Check(context.Background(), client, "northgate.example", Options{})
	if resSingle.Status != "ok" || len(resSingle.Findings) != 1 || resSingle.Findings[0].Code != "dkim_single_ms_selector" {
		t.Fatalf("expected single selector note, got %+v", resSingle)
	}
}

func TestDKIM_CNAMEWithoutKeyRevokedShortKeyAndCustomSelector(t *testing.T) {
	srv, client := newDKIMEnv(t)

	// Valid Microsoft CNAME with no key -> Fail with Defender hint.
	target := "selector1-northgate-example._domainkey.northgate.n-v1.dkim.mail.microsoft"
	srv.SetCNAME("selector1._domainkey.northgate.example", target)
	resNoKey := Check(context.Background(), client, "northgate.example", Options{})
	if resNoKey.Status != "fail" || len(resNoKey.Findings) == 0 || resNoKey.Findings[0].Code != "dkim_m365_not_enabled" {
		t.Fatalf("expected dkim_m365_not_enabled fail, got %+v", resNoKey)
	}

	// Revoked key (p= empty) -> Fail.
	srv.Delete("selector1._domainkey.northgate.example", 5)
	srv.SetTXTString("selector1._domainkey.northgate.example", "v=DKIM1; k=rsa; p=")
	resRevoked := Check(context.Background(), client, "northgate.example", Options{})
	if resRevoked.Status != "fail" || len(resRevoked.Findings) == 0 || resRevoked.Findings[0].Code != "dkim_revoked" {
		t.Fatalf("expected dkim_revoked fail, got %+v", resRevoked)
	}

	// Custom selector with 1024-bit RSA key -> Pass with short-key note.
	key1024 := genRSAKeyBase64(t, 1024)
	srv.SetTXTString("mail2026._domainkey.northgate.example", "v=DKIM1; k=rsa; p="+key1024)
	resCustom := Check(context.Background(), client, "northgate.example", Options{ExtraSelectors: []string{"mail2026"}})
	if resCustom.Status != "ok" {
		t.Fatalf("expected ok with custom selector, got %+v", resCustom)
	}
	foundShort := false
	for _, f := range resCustom.Findings {
		if f.Code == "dkim_short_rsa" {
			foundShort = true
		}
	}
	if !foundShort {
		t.Fatalf("expected dkim_short_rsa note for 1024-bit key, got %+v", resCustom.Findings)
	}

	// Parked domain -> off (Not needed).
	resParked := Check(context.Background(), client, "northgate.example", Options{IsParked: true})
	if resParked.Status != "off" {
		t.Fatalf("expected off for parked domain, got %s", resParked.Status)
	}
}

func TestDKIM_K6_WildcardProbeCloudflareSelectorAndNonM365Advice(t *testing.T) {
	srv, client := newDKIMEnv(t)
	key2048 := genRSAKeyBase64(t, 2048)

	// 1. Wildcard *._domainkey TXT "v=DKIM1; p=" without M365 or valid key -> dkim_missing (not dkim_revoked) + wildcard note + non-M365 message.
	srv.SetTXTString("*._domainkey.northgate.example", "v=DKIM1; p=")
	resFail := Check(context.Background(), client, "northgate.example", Options{})
	if resFail.Status != "fail" {
		t.Fatalf("status=%s want fail", resFail.Status)
	}
	hasWildcardNote := false
	hasMissing := false
	for _, f := range resFail.Findings {
		if f.Code == "dkim_revoked" {
			t.Fatalf("wildcard mistakenly reported as dkim_revoked: %+v", f)
		}
		if f.Code == "dkim_wildcard" && f.Level == "note" {
			hasWildcardNote = true
		}
		if f.Code == "dkim_missing" && f.Message == "No DKIM key found at the selectors checked. Add the selector your mail service uses." {
			hasMissing = true
		}
	}
	if !hasWildcardNote || !hasMissing {
		t.Fatalf("expected wildcard note and non-M365 dkim_missing message, got %+v", resFail.Findings)
	}

	// 2. Cloudflare MX hosts automatically try selector cf2024-1 alongside wildcard.
	srv.SetTXTString("cf2024-1._domainkey.northgate.example", "v=DKIM1; k=rsa; p="+key2048)
	resCF := Check(context.Background(), client, "northgate.example", Options{CloudflareMX: true})
	if resCF.Status != "ok" {
		t.Fatalf("expected ok via cf2024-1 with CloudflareMX, got %+v", resCF)
	}
}

func TestDKIM_K8_EmptySecondSelectorAndMicrosoft1024BitHint(t *testing.T) {
	srv, client := newDKIMEnv(t)
	key1024 := genRSAKeyBase64(t, 1024)
	c1 := "selector1-northgate-example._domainkey.northgate.onmicrosoft.com"
	c2 := "selector2-northgate-example._domainkey.northgate.onmicrosoft.com"
	srv.SetCNAME("selector1._domainkey.northgate.example", c1)
	srv.SetCNAME("selector2._domainkey.northgate.example", c2)
	srv.SetTXTString(c1, "v=DKIM1; k=rsa; p="+key1024)

	res := Check(context.Background(), client, "northgate.example", Options{})
	if res.Status != "ok" {
		t.Fatalf("status=%s want ok", res.Status)
	}
	hasNormalSecondNote := false
	hasPowerShellHint := false
	for _, f := range res.Findings {
		if f.Code == "dkim_single_ms_selector" {
			if f.Message == "The other selector has no key yet. This is normal until the first key rotation." && f.ActionHint == "" {
				hasNormalSecondNote = true
			} else {
				t.Errorf("unexpected dkim_single_ms_selector finding when both CNAMEs exist: %+v", f)
			}
		}
		if f.Code == "dkim_short_rsa" {
			if contains := "Rotate-DkimSigningConfig -KeySize 2048 -Identity northgate.example"; len(f.ActionHint) > 0 && contains != "" && f.ActionHint != "" {
				if stringsContains(f.ActionHint, contains) && stringsContains(f.ActionHint, "inactive selector") {
					hasPowerShellHint = true
				}
			}
		}
	}
	if !hasNormalSecondNote || !hasPowerShellHint {
		t.Fatalf("missing expected K8 findings (single=%v ps=%v): %+v", hasNormalSecondNote, hasPowerShellHint, res.Findings)
	}

	// If selector2 CNAME is missing while selector1 works -> still advise publishing both.
	srv.Delete("selector2._domainkey.northgate.example", 5)
	resMissingCNAME := Check(context.Background(), client, "northgate.example", Options{})
	foundPublishBoth := false
	for _, f := range resMissingCNAME.Findings {
		if f.Code == "dkim_single_ms_selector" && stringsContains(f.ActionHint, "Publish both") {
			foundPublishBoth = true
		}
	}
	if !foundPublishBoth {
		t.Fatalf("expected 'Publish both' when selector2 CNAME is missing, got %+v", resMissingCNAME.Findings)
	}
}

func TestDKIM_M1_MatchShapeAndSelectorNumber(t *testing.T) {
	if ok, fmtName := MatchMicrosoftCNAME("selector1-northgate-example02i._domainkey.tenant.onmicrosoft.com", "selector1"); !ok || fmtName != "legacy" {
		t.Fatalf("expected legacy match for selector1 with short code, got %v %q", ok, fmtName)
	}
	if ok, fmtName := MatchMicrosoftCNAME("selector2-northgateexample._domainkey.tenant.n-v1.dkim.mail.microsoft", "selector2"); !ok || fmtName != "new" {
		t.Fatalf("expected new match for selector2 without hyphen, got %v %q", ok, fmtName)
	}
	if ok, _ := MatchMicrosoftCNAME("selector2-northgate-example._domainkey.tenant.onmicrosoft.com", "selector1"); ok {
		t.Fatalf("selector1 must not match selector2 CNAME target")
	}
	if ok, _ := MatchMicrosoftCNAME("selector1-northgate-example._domainkey.tenant.onmicrosoft.com", "custom1"); ok {
		t.Fatalf("custom selector must not match selector1 CNAME target")
	}
}

func stringsContains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && func() bool {
		for i := 0; i <= len(s)-len(sub); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	}())
}
