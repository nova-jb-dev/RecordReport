package spf

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/testutil/fakedns"
)

func newSPFEnv(t *testing.T) (*fakedns.Server, *dnsx.Client) {
	t.Helper()
	srv, err := fakedns.New()
	if err != nil {
		t.Fatalf("fakedns: %v", err)
	}
	t.Cleanup(srv.Close)

	srv.SetNS("example.com", "ns1.example.com", "ns2.example.com")
	srv.SetNS("example.net", "ns1.example.com", "ns2.example.com")
	srv.SetNS("northgate.example", "ns1.example.com", "ns2.example.com")
	srv.SetNS("outlook.com", "ns1.example.com", "ns2.example.com")
	srv.SetA("ns1.example.com", "192.0.2.53")
	srv.SetA("ns2.example.com", "192.0.2.54")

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

func TestSPF_DuplicateAndMergedM365EndsWithHardFail(t *testing.T) {
	srv, client := newSPFEnv(t)
	srv.SetTXTString("northgate.example",
		"v=spf1 include:spf.protection.outlook.com -all",
		"v=spf1 include:_spf.postwing.example ~all",
	)

	res := Check(context.Background(), client, "northgate.example", Options{UsesM365: true})
	if res.Status != "fail" {
		t.Fatalf("expected fail on duplicate SPF, got %s", res.Status)
	}
	wantMerged := "v=spf1 include:spf.protection.outlook.com include:_spf.postwing.example -all"
	if res.MergedSuggestion != wantMerged {
		t.Fatalf("MergedSuggestion = %q, want %q", res.MergedSuggestion, wantMerged)
	}
}

func TestSPF_SuggestMergedSPFEmptyMechanisms(t *testing.T) {
	if got := SuggestMergedSPF(nil, false, false); got != "" {
		t.Fatalf("SuggestMergedSPF(nil, false, false) = %q, want empty", got)
	}
	if got := SuggestMergedSPF(nil, true, false); got != "" {
		t.Fatalf("SuggestMergedSPF(nil, true, false) = %q, want empty", got)
	}
	if got := SuggestMergedSPF([]string{"v=spf1 -all"}, true, false); got != "" {
		t.Fatalf("SuggestMergedSPF(-all only, unparked) = %q, want empty", got)
	}
	if got := SuggestMergedSPF(nil, false, true); got != "v=spf1 -all" {
		t.Fatalf("SuggestMergedSPF(nil, false, true) = %q, want v=spf1 -all", got)
	}
}

func TestSPF_SoftFailAndHardFailBothAcceptedWithoutNote(t *testing.T) {
	srv, client := newSPFEnv(t)
	srv.SetTXTString("spf.protection.outlook.com", "v=spf1 ip4:192.0.2.0/24 -all")

	for _, rec := range []string{
		"v=spf1 include:spf.protection.outlook.com ~all",
		"v=spf1 include:spf.protection.outlook.com -all",
	} {
		srv.SetTXTString("northgate.example", rec)
		res := Check(context.Background(), client, "northgate.example", Options{UsesM365: true})
		if res.Status != "ok" || len(res.Findings) != 0 {
			t.Fatalf("record %q: expected clean ok with 0 findings per Section A, got status=%s findings=%+v", rec, res.Status, res.Findings)
		}
		if !strings.Contains(res.DetailNote, "RFC 9989") || !strings.Contains(res.DetailNote, "Microsoft") {
			t.Fatalf("expected M365 DetailNote mentioning Microsoft and RFC 9989, got %q", res.DetailNote)
		}
	}

	nonM365 := Check(context.Background(), client, "northgate.example", Options{UsesM365: false})
	if strings.Contains(nonM365.DetailNote, "Microsoft") {
		t.Fatalf("non-M365 DetailNote must not mention Microsoft, got %q", nonM365.DetailNote)
	}
	if !strings.Contains(nonM365.DetailNote, "RFC 9989") {
		t.Fatalf("expected non-M365 DetailNote referencing RFC 9989, got %q", nonM365.DetailNote)
	}
}

func TestSPF_TenLookupsWarnsElevenFails(t *testing.T) {
	srv, client := newSPFEnv(t)
	var inc10, inc11 []string
	for i := 1; i <= 11; i++ {
		d := fmt.Sprintf("s%d.example.net", i)
		srv.SetTXTString(d, "v=spf1 ip4:192.0.2.0/24 -all")
		if i <= 10 {
			inc10 = append(inc10, "include:"+d)
		}
		inc11 = append(inc11, "include:"+d)
	}

	srv.SetTXTString("northgate.example", "v=spf1 "+strings.Join(inc10, " ")+" -all")
	res10 := Check(context.Background(), client, "northgate.example", Options{})
	if res10.Status != "warn" || res10.LookupCount != 10 {
		t.Fatalf("expected warn at 10 lookups, got status=%s lookups=%d", res10.Status, res10.LookupCount)
	}

	srv.SetTXTString("northgate.example", "v=spf1 "+strings.Join(inc11, " ")+" -all")
	res11 := Check(context.Background(), client, "northgate.example", Options{})
	if res11.Status != "fail" || res11.LookupCount != 11 {
		t.Fatalf("expected fail at 11 lookups, got status=%s lookups=%d", res11.Status, res11.LookupCount)
	}
}

func TestSPF_NestedIncludesLoopsVoidAndSplitStrings(t *testing.T) {
	srv, client := newSPFEnv(t)

	// Nested include + split TXT string.
	srv.SetTXT("northgate.example", []string{"v=spf1 include:a.example.net ", "include:void1.example.net include:void2.example.net include:void3.example.net -all"})
	srv.SetTXTString("a.example.net", "v=spf1 include:b.example.net -all")
	srv.SetTXTString("b.example.net", "v=spf1 ip4:198.51.100.0/24 -all")

	res := Check(context.Background(), client, "northgate.example", Options{})
	if res.LookupCount != 5 {
		t.Fatalf("expected 5 lookups (a, b, 3 voids), got %d", res.LookupCount)
	}
	if res.VoidCount != 3 || res.Status != "warn" {
		t.Fatalf("expected 3 void lookups warning, got void=%d status=%s", res.VoidCount, res.Status)
	}

	// Include loop -> Fail.
	srv.SetTXTString("northgate.example", "v=spf1 include:loop1.example.net -all")
	srv.SetTXTString("loop1.example.net", "v=spf1 include:loop2.example.net -all")
	srv.SetTXTString("loop2.example.net", "v=spf1 include:loop1.example.net -all")
	loopRes := Check(context.Background(), client, "northgate.example", Options{})
	if loopRes.Status != "fail" {
		t.Fatalf("expected fail on include loop, got %s", loopRes.Status)
	}
}

func TestSPF_MacroAndParkedAndPlusAll(t *testing.T) {
	srv, client := newSPFEnv(t)

	// Macro -> Note, does not evaluate macro.
	srv.SetTXTString("northgate.example", "v=spf1 exists:%{i}._spf.example.net -all")
	mRes := Check(context.Background(), client, "northgate.example", Options{})
	if !mRes.MacroStoppedFullCount || mRes.Status != "ok" {
		t.Fatalf("expected MacroStoppedFullCount=true and ok, got %+v", mRes)
	}

	// +all -> Fail.
	srv.SetTXTString("northgate.example", "v=spf1 +all")
	pRes := Check(context.Background(), client, "northgate.example", Options{})
	if pRes.Status != "fail" {
		t.Fatalf("expected fail on +all, got %s", pRes.Status)
	}

	// Parked domain must use v=spf1 -all.
	srv.SetTXTString("northgate.example", "v=spf1 ~all")
	pkBad := Check(context.Background(), client, "northgate.example", Options{IsParked: true})
	if pkBad.Status != "fail" {
		t.Fatalf("expected fail for parked domain with ~all, got %s", pkBad.Status)
	}
	srv.SetTXTString("northgate.example", "v=spf1 -all")
	pkOK := Check(context.Background(), client, "northgate.example", Options{IsParked: true})
	if pkOK.Status != "ok" {
		t.Fatalf("expected ok for parked domain with v=spf1 -all, got %s", pkOK.Status)
	}
}

func TestF7_SingleDeadIncludeWarns(t *testing.T) {
	srv, client := newSPFEnv(t)
	srv.SetTXTString("spf.protection.outlook.com", "v=spf1 ip4:192.0.2.0/24 -all")

	// Case 1: NXDOMAIN include (only 1 void lookup -> still warns per RFC 7208 §5.2!).
	srv.SetTXTString("northgate.example", "v=spf1 include:spf.protection.outlook.com include:_spf.closed.example -all")
	res1 := Check(context.Background(), client, "northgate.example", Options{UsesM365: true})
	if res1.Status != "warn" {
		t.Fatalf("expected warn for single NXDOMAIN dead include, got %s", res1.Status)
	}
	found1 := false
	for _, f := range res1.Findings {
		if f.Code == "spf_dead_include" && strings.Contains(f.Message, "_spf.closed.example") {
			found1 = true
		}
	}
	if !found1 {
		t.Fatalf("expected spf_dead_include finding naming _spf.closed.example, got %+v", res1.Findings)
	}

	// Case 2: TXT record exists without v=spf1 -> also warns per RFC 7208 §5.2!
	srv.SetTXTString("_spf.notspf.example.net", "google-site-verification=abc123")
	srv.SetTXTString("northgate.example", "v=spf1 include:spf.protection.outlook.com include:_spf.notspf.example.net -all")
	res2 := Check(context.Background(), client, "northgate.example", Options{UsesM365: true})
	if res2.Status != "warn" {
		t.Fatalf("expected warn for non-SPF TXT dead include, got %s", res2.Status)
	}
}

func TestSPF_K2_BrokenOrOverLimitSuggestionOmitted(t *testing.T) {
	t.Run("single broken record is not suggested back", func(t *testing.T) {
		srv, client := newSPFEnv(t)
		srv.SetTXTString("spf.protection.outlook.com", "v=spf1 ip4:192.0.2.0/24 -all")
		srv.SetTXTString("northgate.example", "v=spf1 ip4:300.1.1.1 include:spf.protection.outlook.com -all")

		res := Check(context.Background(), client, "northgate.example", Options{UsesM365: true})
		if res.Status != "fail" {
			t.Fatalf("status=%s want fail", res.Status)
		}
		if res.MergedSuggestion != "" {
			t.Fatalf("MergedSuggestion=%q want empty for broken single record", res.MergedSuggestion)
		}
		hasSyntax := false
		for _, f := range res.Findings {
			if f.Code == "spf_syntax" {
				hasSyntax = true
			}
		}
		if !hasSyntax {
			t.Fatalf("expected spf_syntax finding, got %+v", res.Findings)
		}
	})

	t.Run("two records merging to syntax error omit suggestion and report syntax error", func(t *testing.T) {
		srv, client := newSPFEnv(t)
		srv.SetTXTString("spf.protection.outlook.com", "v=spf1 ip4:192.0.2.0/24 -all")
		srv.SetTXTString("northgate.example",
			"v=spf1 include:spf.protection.outlook.com -all",
			"v=spf1 ip4:300.1.1.1 ~all",
		)

		res := Check(context.Background(), client, "northgate.example", Options{UsesM365: true})
		if res.Status != "fail" {
			t.Fatalf("status=%s want fail", res.Status)
		}
		if res.MergedSuggestion != "" {
			t.Fatalf("MergedSuggestion=%q want empty when merged record has syntax error", res.MergedSuggestion)
		}
		var codes []string
		hasSyntax := false
		for _, f := range res.Findings {
			codes = append(codes, f.Code)
			if f.Code == "spf_syntax" {
				hasSyntax = true
			}
		}
		if !hasSyntax {
			t.Fatalf("expected spf_syntax finding in %v (%+v)", codes, res.Findings)
		}
	})

	t.Run("two records merging to over 10 lookups omit suggestion and report lookup limit", func(t *testing.T) {
		srv, client := newSPFEnv(t)
		var incA, incB []string
		for i := 1; i <= 12; i++ {
			d := fmt.Sprintf("inc%d.example.net", i)
			srv.SetTXTString(d, "v=spf1 ip4:192.0.2.0/24 -all")
			if i <= 6 {
				incA = append(incA, "include:"+d)
			} else {
				incB = append(incB, "include:"+d)
			}
		}
		srv.SetTXTString("northgate.example",
			"v=spf1 "+strings.Join(incA, " ")+" -all",
			"v=spf1 "+strings.Join(incB, " ")+" ~all",
		)

		res := Check(context.Background(), client, "northgate.example", Options{})
		if res.Status != "fail" {
			t.Fatalf("status=%s want fail", res.Status)
		}
		if res.MergedSuggestion != "" {
			t.Fatalf("MergedSuggestion=%q want empty when merged record exceeds 10 lookups", res.MergedSuggestion)
		}
		hasTooMany := false
		for _, f := range res.Findings {
			if f.Code == "spf_too_many_lookups" {
				hasTooMany = true
			}
		}
		if !hasTooMany {
			t.Fatalf("expected spf_too_many_lookups finding, got %+v", res.Findings)
		}
	})
}
