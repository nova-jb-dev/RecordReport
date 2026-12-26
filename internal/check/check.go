// Package check orchestrates MX, SPF, DKIM, and DMARC checks for one or many domains.
package check

import (
	"context"
	"encoding/json"
	"strings"
	"sync"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/dkim"
	"github.com/nova-jb-dev/RecordReport/internal/dmarc"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/limits"
	"github.com/nova-jb-dev/RecordReport/internal/spf"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// DomainInput specifies everything needed to check a single domain.
type DomainInput struct {
	DomainID              int64
	FQDN                  string
	IsParked              bool
	M365Override          *bool
	ExtraSelectors        []string
	UsualMailboxes        []string
	ConfirmedDestinations []dmarc.ConfirmedDest
}

// Outcome holds the complete structured result of checking a single domain.
type Outcome struct {
	DomainID      int64
	FQDN          string
	OverallStatus string // pass, pass_with_notes, fail, couldnt_check, still_updating
	SPF           spf.Result
	DKIM          dkim.Result
	DMARC         dmarc.Result
	MXs           []dnsx.MXRecord
	M365Detected  bool
	DNSRoute      dnsx.Route
	CachedWarning bool
	Findings      []store.CheckFinding
	ErrorDetail   string
	Record        store.CheckRecord
}

// Progress reports incremental bulk-check completion.
type Progress struct {
	Completed     int
	Total         int
	CurrentDomain string
	Route         dnsx.Route
}

// CheckOne executes MX, DKIM, SPF, and DMARC checks for a single domain.
func CheckOne(ctx context.Context, resolver dnsx.Resolver, clk clock.Clock, in DomainInput) Outcome {
	if clk == nil {
		clk = clock.RealClock{}
	}
	fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.FQDN), "."))

	// 1. Always look up MX on every checked domain (Section 5).
	mxRes := resolver.QueryOwn(ctx, fqdn, dnsx.TypeMX)
	mxM365 := isM365MX(mxRes.MXs)
	cloudflareMX := isCloudflareMX(mxRes.MXs)

	// 2. Check DKIM first so Microsoft DKIM CNAMEs feed into M365 detection.
	dkimRes := dkim.Check(ctx, resolver, fqdn, dkim.Options{
		IsParked:       in.IsParked,
		ExtraSelectors: in.ExtraSelectors,
		M365MX:         mxM365,
		M365Override:   in.M365Override,
		CloudflareMX:   cloudflareMX,
	})

	m365Detected := mxM365 || dkimRes.HasMicrosoftCNAME
	usesM365 := m365Detected
	if in.M365Override != nil {
		usesM365 = *in.M365Override
	}

	// 3. Check SPF.
	spfRes := spf.Check(ctx, resolver, fqdn, spf.Options{
		UsesM365: usesM365,
		IsParked: in.IsParked,
	})

	// 4. Check DMARC & RUA destinations.
	dmarcRes := dmarc.Check(ctx, resolver, fqdn, dmarc.Options{
		UsualMailboxes:        in.UsualMailboxes,
		ConfirmedDestinations: in.ConfirmedDestinations,
		IsParked:              in.IsParked,
	})

	// Aggregate route & cached warning.
	route := dnsx.RouteDirect
	cached := false
	for _, r := range []struct {
		rt dnsx.Route
		c  bool
	}{
		{mxRes.Route, mxRes.CachedWarning},
		{spfRes.Route, spfRes.CachedWarning},
		{dkimRes.Route, dkimRes.CachedWarning},
		{dmarcRes.Route, dmarcRes.CachedWarning},
	} {
		if r.c {
			cached = true
			if r.rt != "" {
				route = r.rt
			}
		}
	}

	var findings []store.CheckFinding
	addFindings := func(proto string, level, code, msg, hint string) {
		findings = append(findings, store.CheckFinding{
			Protocol:   proto,
			Level:      level,
			Code:       code,
			Message:    msg,
			ActionHint: hint,
			SortOrder:  len(findings),
		})
	}
	for _, f := range spfRes.Findings {
		addFindings("spf", f.Level, f.Code, f.Message, f.ActionHint)
	}
	for _, f := range dkimRes.Findings {
		addFindings("dkim", f.Level, f.Code, f.Message, f.ActionHint)
	}
	for _, f := range dmarcRes.Findings {
		addFindings(f.Protocol, f.Level, f.Code, f.Message, f.ActionHint)
	}
	if cached {
		addFindings("dns", "note", "dns_doh_cached",
			"Direct DNS on port 53 was blocked, so this check used DNS-over-HTTPS ("+string(route)+") and the answer may be cached.",
			"Recheck again if you just changed a DNS record.")
	}
	if mxRes.SingleNSWarning || spfRes.SingleNSWarning || dkimRes.SingleNSWarning || dmarcRes.SingleNSWarning {
		detail := firstNonEmpty(dmarcRes.SingleNSDetail, spfRes.SingleNSDetail, dkimRes.SingleNSDetail, mxRes.SingleNSDetail,
			"Only one authoritative nameserver answered, so the DNS record could not be cross-checked against a second nameserver.")
		addFindings("dns", "note", "dns_single_ns", detail, "Recheck later if you recently updated DNS records.")
	}

	// Overall status:
	// Timeout / server failure NEVER becomes Fail; NS disagreement yields still_updating.
	overall := "pass"
	var errDetail string
	switch {
	case spfRes.Status == "still_updating" || dkimRes.Status == "still_updating" || dmarcRes.Status == "still_updating" || mxRes.Outcome == dnsx.OutcomeStillUpdating:
		overall = "still_updating"
		errDetail = firstNonEmpty(spfRes.ErrorDetail, dkimRes.ErrorDetail, dmarcRes.ErrorDetail, mxRes.Detail)
	case spfRes.Status == "err" || dkimRes.Status == "err" || dmarcRes.Status == "err" || mxRes.Outcome == dnsx.OutcomeTempError:
		overall = "couldnt_check"
		errDetail = firstNonEmpty(spfRes.ErrorDetail, dkimRes.ErrorDetail, dmarcRes.ErrorDetail, mxRes.Detail)
	case spfRes.Status == "fail" || dkimRes.Status == "fail" || dmarcRes.Status == "fail":
		overall = "fail"
	case len(findings) > 0:
		overall = "pass_with_notes"
	}

	// Map protocol statuses to store enum (ok, warn, fail, rev, off, err).
	spfSt := normaliseProtoStatus(spfRes.Status)
	dkimSt := normaliseProtoStatus(dkimRes.Status)
	dmarcSt := normaliseProtoStatus(dmarcRes.Status)

	rec := store.CheckRecord{
		DomainID:          in.DomainID,
		CheckedAt:         clk.NowUTC(),
		OverallStatus:     overall,
		SPFStatus:         spfSt,
		DKIMStatus:        dkimSt,
		DMARCStatus:       dmarcSt,
		DNSRoute:          string(route),
		DNSCachedWarning:  cached,
		M365Detected:      m365Detected,
		MXRecordsJSON:     mustJSON(mxRes.MXs),
		SPFRecordsJSON:    mustJSON(spfRes.RawRecords),
		SPFLookupCount:    spfRes.LookupCount,
		SPFVoidCount:      spfRes.VoidCount,
		SPFTreeJSON:       mustJSON(spfRes.Tree),
		SuggestedSPF:      spfRes.MergedSuggestion,
		DKIMResultsJSON:   mustJSON(dkimRes.Selectors),
		DMARCRecordsJSON:  mustJSON(dmarcRes.RawRecords),
		DMARCPolicyDomain: dmarcRes.PolicyDomain,
		DMARCInherited:    dmarcRes.Inherited,
		DMARCParsedJSON:   mustJSON(dmarcRes.Parsed),
		RUAChecksJSON:     mustJSON(dmarcRes.RUAChecks),
		ErrorDetail:       errDetail,
		Findings:          findings,
	}

	return Outcome{
		DomainID:      in.DomainID,
		FQDN:          fqdn,
		OverallStatus: overall,
		SPF:           spfRes,
		DKIM:          dkimRes,
		DMARC:         dmarcRes,
		MXs:           mxRes.MXs,
		M365Detected:  m365Detected,
		DNSRoute:      route,
		CachedWarning: cached,
		Findings:      findings,
		ErrorDetail:   errDetail,
		Record:        rec,
	}
}

// RunBulk checks inputs concurrently up to concurrency workers, honouring context cancellation.
// It resets per-run port-53 block detection at the start of every run so direct DNS is tried again (F5).
func RunBulk(ctx context.Context, resolver dnsx.Resolver, clk clock.Clock, inputs []DomainInput, concurrency int, onProgress func(Progress)) []Outcome {
	if resolver != nil {
		resolver.ResetRunState()
	}
	if concurrency < limits.MinDNSConcurrency {
		concurrency = limits.DefaultDNSConcurrency
	}
	if concurrency > limits.MaxDNSConcurrency {
		concurrency = limits.MaxDNSConcurrency
	}
	if len(inputs) == 0 {
		return nil
	}
	if concurrency > len(inputs) {
		concurrency = len(inputs)
	}

	results := make([]Outcome, len(inputs))
	jobs := make(chan int, len(inputs))
	for i := range inputs {
		jobs <- i
	}
	close(jobs)

	var (
		wg        sync.WaitGroup
		progMu    sync.Mutex
		completed int
	)

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				out := CheckOne(ctx, resolver, clk, inputs[idx])
				if ctx.Err() != nil {
					return
				}
				results[idx] = out
				if onProgress != nil {
					progMu.Lock()
					completed++
					p := Progress{
						Completed:     completed,
						Total:         len(inputs),
						CurrentDomain: inputs[idx].FQDN,
						Route:         out.DNSRoute,
					}
					progMu.Unlock()
					onProgress(p)
				}
			}
		}()
	}
	wg.Wait()
	return results
}

func isM365MX(mxs []dnsx.MXRecord) bool {
	for _, mx := range mxs {
		h := strings.ToLower(strings.TrimSuffix(mx.Host, "."))
		if strings.HasSuffix(h, ".mail.protection.outlook.com") || strings.HasSuffix(h, ".mx.microsoft") {
			return true
		}
	}
	return false
}

func isCloudflareMX(mxs []dnsx.MXRecord) bool {
	for _, mx := range mxs {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(mx.Host), "."))
		if h == "mx.cloudflare.net" || strings.HasSuffix(h, ".mx.cloudflare.net") {
			return true
		}
	}
	return false
}

func normaliseProtoStatus(st string) string {
	switch st {
	case "ok", "warn", "fail", "rev", "off", "err":
		return st
	case "still_updating":
		return "err"
	default:
		return "err"
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}
