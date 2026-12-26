// Package sender groups DMARC report rows into sending sources (B1),
// detects forwarded mail strictly (B2), evaluates the 4-way SPF/DKIM matrix,
// and enriches cached post-import reverse DNS (C6).
package sender

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/limits"
	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/store"
	"golang.org/x/net/publicsuffix"
)

// KnownSenderRef describes an existing sender's observed selectors and networks for B2 forwarding checks.
type KnownSenderRef struct {
	SenderID       int64
	IdentityKey    string
	DisplayName    string
	IsMicrosoft365 bool
	IsMatching     bool
	IsGenuine      bool
	Selectors      map[string]bool
	Networks       map[string]bool
}

// RowClassification is the evaluated auth, forwarding, and sender-grouping outcome for one report row.
type RowClassification struct {
	DKIMStatus           string // matches, mismatch, fails, inconsistent
	SPFStatus            string // matches, mismatch, fails, inconsistent
	DMARCPass            bool
	IsMatching           bool
	IsForwarded          bool
	ForwardedViaSenderID *int64
	IdentityKey          string
	DefaultName          string
	DefaultDetail        string
	IsMicrosoft365       bool
	AlignedSelector      string
	NetworkPrefix        string
}

// EvaluateRow computes the 4-way SPF/DKIM auth status, B2 forwarding status, and B1 sender identity.
func EvaluateRow(
	policyDomain string,
	adkim string,
	aspf string,
	row report.ParsedRow,
	rdns *store.IPRDNSCache,
	known []KnownSenderRef,
) RowClassification {
	clientOrg := OrgBaseDomain(policyDomain)
	if adkim == "" {
		adkim = "r"
	}
	if aspf == "" {
		aspf = "r"
	}

	// 1. 4-way SPF and DKIM evaluation (Section 7).
	dkimStatus := evalDKIMStatus(row, adkim)
	spfStatus := evalSPFStatus(row, aspf)
	dmarcPass := row.EvalDKIM == "pass" || row.EvalSPF == "pass"
	isMatching := dmarcPass

	netPrefix := NetworkPrefix(row.SourceIP)

	// Collect passing DKIM domains & aligned selector.
	var nonClientDKIMDomain string
	var alignedSelector string
	var anySelector string
	for _, d := range row.AuthDKIM {
		if anySelector == "" && d.Selector != "" {
			anySelector = d.Selector
		}
		if d.Result != "pass" {
			continue
		}
		if isAligned(d.Domain, row.HeaderFrom, adkim) {
			if alignedSelector == "" && d.Selector != "" {
				alignedSelector = d.Selector
			}
		} else if d.Domain != "" && !strings.EqualFold(OrgBaseDomain(d.Domain), clientOrg) {
			if nonClientDKIMDomain == "" {
				nonClientDKIMDomain = OrgBaseDomain(d.Domain)
			}
		}
	}

	// Check reverse DNS (confirmed only).
	var ptrHost, ptrOrg, ptrProvider string
	var ptrConfirmed bool
	if rdns != nil && rdns.Confirmed && rdns.PTRHostname != "" {
		ptrHost = rdns.PTRHostname
		ptrConfirmed = true
		ptrProvider = rdns.ProviderName
		if ptrProvider == "" {
			ptrProvider = DetectProviderFromHostname(ptrHost)
		}
		ptrOrg = rdns.OrgDomain
		if ptrOrg == "" {
			ptrOrg = OrgBaseDomain(ptrHost)
		}
	}

	// 2. B2 & F1 strict Forwarded detection.
	// F1: Never label a row forwarded when SPF passes with a matching domain.
	isForwarded := false
	var forwardedVia *int64

	if row.EvalSPF != "pass" {
		// Rule B2a: report explicitly specifies a forwarding or mailing-list override reason.
		for _, rsn := range row.OverrideReasons {
			switch rsn.Type {
			case "forwarded", "trusted_forwarder", "mailing_list":
				isForwarded = true
			}
		}

		// Rule B2b: matching DKIM signature uses a selector belonging to a known sender,
		// and the email came from outside that sender's network.
		// F1: If the reverse name lookup has not completed yet (rdns == nil), do NOT use the selector rule;
		// leave the row as an ordinary sender until reverse DNS finishes.
		// If the report has no selector, never guess.
		if rdns != nil && row.EvalDKIM == "pass" && alignedSelector != "" {
			if ownerID, outsideNet := matchKnownSelectorOutsideNetwork(alignedSelector, netPrefix, ptrProvider, known); outsideNet {
				isForwarded = true
				if ownerID > 0 {
					id := ownerID
					forwardedVia = &id
				}
			}
		}

		// If forwarded via report override reason and an aligned selector matches a known sender, link it for B2 exemption.
		if isForwarded && forwardedVia == nil && row.EvalDKIM == "pass" && alignedSelector != "" {
			if ownerID := findSelectorOwner(alignedSelector, netPrefix, known); ownerID > 0 {
				id := ownerID
				forwardedVia = &id
			}
		}
	}

	// 3. B1: Work out WHO sent it separately from WHETHER IT MATCHES.
	matchSuffix := "nomatch"
	if isMatching {
		matchSuffix = "match"
	}

	if isForwarded {
		viaPart := "generic"
		var detail string
		if forwardedVia != nil {
			viaPart = fmt.Sprintf("via:%d", *forwardedVia)
			detail = fmt.Sprintf("Forwarded copies (%s)", row.SourceIP)
		} else if ptrHost != "" {
			detail = fmt.Sprintf("Forwarded via %s", ptrHost)
		} else {
			detail = fmt.Sprintf("Forwarded via %s", row.SourceIP)
		}
		return RowClassification{
			DKIMStatus:           dkimStatus,
			SPFStatus:            spfStatus,
			DMARCPass:            dmarcPass,
			IsMatching:           isMatching,
			IsForwarded:          true,
			ForwardedViaSenderID: forwardedVia,
			IdentityKey:          fmt.Sprintf("fwd:%s|%s", viaPart, matchSuffix),
			DefaultName:          "Forwarded copies",
			DefaultDetail:        detail,
			AlignedSelector:      alignedSelector,
			NetworkPrefix:        netPrefix,
		}
	}

	// Priority 1: Passing DKIM domain that is NOT the client's (services often double-sign).
	if nonClientDKIMDomain != "" {
		if isOnMicrosoftOrg(nonClientDKIMDomain) {
			return classifyOnMicrosoft(nonClientDKIMDomain, row.SourceIP, dkimStatus, spfStatus, dmarcPass, isMatching, matchSuffix, alignedSelector, netPrefix)
		}
		name := nonClientDKIMDomain
		if !isMatching {
			name = nonClientDKIMDomain + " (not matching)"
		}
		return RowClassification{
			DKIMStatus:      dkimStatus,
			SPFStatus:       spfStatus,
			DMARCPass:       dmarcPass,
			IsMatching:      isMatching,
			IdentityKey:     fmt.Sprintf("dkim:%s|%s", nonClientDKIMDomain, matchSuffix),
			DefaultName:     name,
			DefaultDetail:   row.SourceIP,
			AlignedSelector: alignedSelector,
			NetworkPrefix:   netPrefix,
		}
	}

	// Priority 2: SPF MAIL FROM organisational domain, if it is NOT the client's.
	spfOrg := extractNonClientSPFOrg(row, clientOrg)
	if spfOrg != "" {
		if isOnMicrosoftOrg(spfOrg) {
			return classifyOnMicrosoft(spfOrg, row.SourceIP, dkimStatus, spfStatus, dmarcPass, isMatching, matchSuffix, alignedSelector, netPrefix)
		}
		name := spfOrg
		if !isMatching {
			name = spfOrg + " (not matching)"
		}
		return RowClassification{
			DKIMStatus:      dkimStatus,
			SPFStatus:       spfStatus,
			DMARCPass:       dmarcPass,
			IsMatching:      isMatching,
			IdentityKey:     fmt.Sprintf("spf:%s|%s", spfOrg, matchSuffix),
			DefaultName:     name,
			DefaultDetail:   row.SourceIP,
			AlignedSelector: alignedSelector,
			NetworkPrefix:   netPrefix,
		}
	}

	// Priority 3: Organisational domain of the confirmed reverse name, with Microsoft 365 recognised by name.
	if ptrConfirmed {
		if ptrProvider == "Microsoft 365" {
			name := "Microsoft 365"
			if !isMatching {
				name = "Microsoft 365 (not matching)"
			}
			return RowClassification{
				DKIMStatus:      dkimStatus,
				SPFStatus:       spfStatus,
				DMARCPass:       dmarcPass,
				IsMatching:      isMatching,
				IsMicrosoft365:  true,
				IdentityKey:     fmt.Sprintf("provider:m365|%s", matchSuffix),
				DefaultName:     name,
				DefaultDetail:   row.SourceIP,
				AlignedSelector: alignedSelector,
				NetworkPrefix:   netPrefix,
			}
		}
		if ptrOrg != "" {
			name := ptrOrg
			if !isMatching {
				name = ptrOrg + " (not matching)"
			}
			return RowClassification{
				DKIMStatus:      dkimStatus,
				SPFStatus:       spfStatus,
				DMARCPass:       dmarcPass,
				IsMatching:      isMatching,
				IdentityKey:     fmt.Sprintf("rdns:%s|%s", ptrOrg, matchSuffix),
				DefaultName:     name,
				DefaultDetail:   fmt.Sprintf("%s (%s)", row.SourceIP, ptrHost),
				AlignedSelector: alignedSelector,
				NetworkPrefix:   netPrefix,
			}
		}
	}

	// Priority 4: DKIM selector together with the network (IPv4 /24, IPv6 /48).
	sel := alignedSelector
	if sel == "" {
		sel = anySelector
	}
	if sel != "" && netPrefix != "" {
		name := fmt.Sprintf("%s (%s)", sel, netPrefix)
		if !isMatching {
			name += " (not matching)"
		}
		return RowClassification{
			DKIMStatus:      dkimStatus,
			SPFStatus:       spfStatus,
			DMARCPass:       dmarcPass,
			IsMatching:      isMatching,
			IdentityKey:     fmt.Sprintf("selnet:%s:%s|%s", sel, netPrefix, matchSuffix),
			DefaultName:     name,
			DefaultDetail:   fmt.Sprintf("Selector %s on %s", sel, netPrefix),
			AlignedSelector: alignedSelector,
			NetworkPrefix:   netPrefix,
		}
	}

	// Priority 5: The IP address.
	name := row.SourceIP
	return RowClassification{
		DKIMStatus:      dkimStatus,
		SPFStatus:       spfStatus,
		DMARCPass:       dmarcPass,
		IsMatching:      isMatching,
		IdentityKey:     fmt.Sprintf("ip:%s|%s", row.SourceIP, matchSuffix),
		DefaultName:     name,
		DefaultDetail:   "No reverse name found",
		AlignedSelector: alignedSelector,
		NetworkPrefix:   netPrefix,
	}
}

func evalDKIMStatus(row report.ParsedRow, adkim string) string {
	if row.EvalDKIM == "pass" {
		return "matches"
	}
	hasAlignedPass := false
	hasOtherPass := false
	for _, d := range row.AuthDKIM {
		if d.Result != "pass" {
			continue
		}
		if isAligned(d.Domain, row.HeaderFrom, adkim) {
			hasAlignedPass = true
		} else {
			hasOtherPass = true
		}
	}
	if hasAlignedPass {
		return "inconsistent"
	}
	if hasOtherPass {
		return "mismatch"
	}
	return "fails"
}

func evalSPFStatus(row report.ParsedRow, aspf string) string {
	if row.EvalSPF == "pass" {
		return "matches"
	}
	hasAlignedPass := false
	hasOtherPass := false
	for _, s := range row.AuthSPF {
		if s.Result != "pass" {
			continue
		}
		if isAligned(s.Domain, row.HeaderFrom, aspf) {
			hasAlignedPass = true
		} else {
			hasOtherPass = true
		}
	}
	if hasAlignedPass {
		return "inconsistent"
	}
	if hasOtherPass {
		return "mismatch"
	}
	return "fails"
}

func isAligned(authDomain, headerFrom, mode string) bool {
	a := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(authDomain), "."))
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(headerFrom), "."))
	if a == "" || h == "" {
		return false
	}
	if mode == "s" {
		return a == h
	}
	return strings.EqualFold(OrgBaseDomain(a), OrgBaseDomain(h))
}

func extractNonClientSPFOrg(row report.ParsedRow, clientOrg string) string {
	for _, s := range row.AuthSPF {
		if s.Domain == "" {
			continue
		}
		org := OrgBaseDomain(s.Domain)
		if org != "" && !strings.EqualFold(org, clientOrg) {
			return org
		}
	}
	if row.EnvelopeFrom != "" {
		org := OrgBaseDomain(row.EnvelopeFrom)
		if org != "" && !strings.EqualFold(org, clientOrg) {
			return org
		}
	}
	return ""
}

func matchKnownSelectorOutsideNetwork(selector, netPrefix, ptrProvider string, known []KnownSenderRef) (int64, bool) {
	sel := strings.ToLower(selector)

	// Built-in Microsoft 365 selectors: selector1 / selector2 coming from outside Microsoft 365!
	if sel == "selector1" || sel == "selector2" {
		if ptrProvider == "Microsoft 365" {
			return 0, false
		}
		// Check whether this IP's network belongs to a known M365 sender in this domain.
		var m365OwnerID int64
		for _, k := range known {
			if k.IsMicrosoft365 && k.IsMatching {
				if netPrefix != "" && k.Networks[netPrefix] {
					return 0, false
				}
				if m365OwnerID == 0 && k.SenderID > 0 {
					m365OwnerID = k.SenderID
				}
			}
		}
		return m365OwnerID, true
	}

	// Check any other known sender that owns this selector and has recorded network(s).
	for _, k := range known {
		if !k.IsMatching || !k.Selectors[sel] || len(k.Networks) == 0 {
			continue
		}
		if netPrefix != "" && !k.Networks[netPrefix] {
			return k.SenderID, true
		}
	}
	return 0, false
}

func findSelectorOwner(selector, netPrefix string, known []KnownSenderRef) int64 {
	ownerID, _ := findSelectorOwnerRef(selector, netPrefix, known)
	return ownerID
}

func findSelectorOwnerRef(selector, netPrefix string, known []KnownSenderRef) (int64, string) {
	sel := strings.ToLower(selector)
	for _, k := range known {
		if !k.IsMatching {
			continue
		}
		if netPrefix != "" && k.Networks[netPrefix] {
			continue
		}
		if sel == "selector1" || sel == "selector2" {
			if k.IsMicrosoft365 {
				return k.SenderID, k.IdentityKey
			}
			continue
		}
		if k.Selectors[sel] {
			return k.SenderID, k.IdentityKey
		}
	}
	return 0, ""
}

// BaseGroupKey returns the canonical sender-entity key with the |match / |nomatch split
// removed and domain-based tiers (dkim, spf, rdns) normalised so matching and non-matching
// rows from the same sending service pair together cleanly (F2).
// Returns "" for forwarded groups, which are not paired as matching/non-matching services.
func BaseGroupKey(identityKey string) string {
	base, _, _ := strings.Cut(strings.TrimSpace(identityKey), "|")
	if base == "" || strings.HasPrefix(base, "fwd:") {
		return ""
	}
	for _, prefix := range []string{"dkim:", "spf:", "rdns:"} {
		if strings.HasPrefix(base, prefix) {
			dom := strings.ToLower(strings.TrimPrefix(base, prefix))
			if dom != "" {
				return "org:" + dom
			}
		}
	}
	if base == "provider:m365" {
		return "provider:m365"
	}
	if strings.HasPrefix(base, "provider:m365:") {
		return "org:" + strings.ToLower(strings.TrimPrefix(base, "provider:m365:"))
	}
	return strings.ToLower(base)
}

func isOnMicrosoftOrg(orgDomain string) bool {
	return strings.HasSuffix(strings.ToLower(orgDomain), ".onmicrosoft.com")
}

func classifyOnMicrosoft(tenantOrg, sourceIP, dkimStatus, spfStatus string, dmarcPass, isMatching bool, matchSuffix, alignedSelector, netPrefix string) RowClassification {
	name := "Microsoft 365"
	key := "provider:m365|match"
	detail := fmt.Sprintf("%s (%s)", tenantOrg, sourceIP)
	if !isMatching {
		name = fmt.Sprintf("Microsoft 365 (%s, not matching)", tenantOrg)
		key = fmt.Sprintf("provider:m365:%s|%s", strings.ToLower(tenantOrg), matchSuffix)
	}
	return RowClassification{
		DKIMStatus:      dkimStatus,
		SPFStatus:       spfStatus,
		DMARCPass:       dmarcPass,
		IsMatching:      isMatching,
		IsMicrosoft365:  true,
		IdentityKey:     key,
		DefaultName:     name,
		DefaultDetail:   detail,
		AlignedSelector: alignedSelector,
		NetworkPrefix:   netPrefix,
	}
}

// DetectProviderFromHostname identifies well-known shared email infrastructure by confirmed reverse name.
func DetectProviderFromHostname(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if strings.HasSuffix(h, ".outbound.protection.outlook.com") ||
		strings.HasSuffix(h, ".mail.protection.outlook.com") ||
		strings.HasSuffix(h, ".protection.outlook.com") ||
		strings.HasSuffix(h, ".mx.microsoft") {
		return "Microsoft 365"
	}
	return ""
}

// NetworkPrefix returns the IPv4 /24 or IPv6 /48 CIDR prefix for B1 priority 4 and B2 network checks.
func NetworkPrefix(ipStr string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is4() {
		p, err := addr.Prefix(24)
		if err == nil {
			return p.String()
		}
	} else {
		p, err := addr.Prefix(48)
		if err == nil {
			return p.String()
		}
	}
	return ""
}

// OrgBaseDomain returns the organisational domain using the Public Suffix List (golang.org/x/net/publicsuffix),
// treating each <tenant>.onmicrosoft.com as its own organisation (F8).
func OrgBaseDomain(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return ""
	}
	// F8: Treat each name.onmicrosoft.com as its own organisation.
	if strings.HasSuffix(h, ".onmicrosoft.com") {
		prefix := strings.TrimSuffix(h, ".onmicrosoft.com")
		parts := strings.Split(prefix, ".")
		if tenant := parts[len(parts)-1]; tenant != "" {
			return tenant + ".onmicrosoft.com"
		}
	}
	if etld, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil && etld != "" {
		return etld
	}
	labels := strings.Split(h, ".")
	if len(labels) <= 2 {
		return h
	}
	return labels[len(labels)-2] + "." + labels[len(labels)-1]
}

// IngestReport stores one parsed report for an existing domain, creating/updating senders,
// recording report-discovered DKIM selectors, and returning the unique source IPs seen (for C6 async rDNS).
func IngestReport(ctx context.Context, st *store.Store, dom store.Domain, rep report.ParsedReport) (store.Report, []string, bool, error) {
	exists, err := st.ReportExists(ctx, rep.OrgName, rep.ReportID, rep.PolicyDomain, rep.BeginTS, rep.EndTS)
	if err != nil {
		return store.Report{}, nil, false, err
	}
	if exists {
		return store.Report{}, nil, true, nil
	}

	known, err := loadKnownSenders(ctx, st, dom.ID)
	if err != nil {
		return store.Report{}, nil, false, err
	}

	utcDay := report.RowUTCDay(rep.BeginTS, rep.EndTS)
	var storeRows []store.ReportRow
	seenIPs := make(map[string]struct{})
	seenSelectors := make(map[string]struct{})

	// First pass: evaluate non-forwarded primary rows first so same-report M365 / service rows
	// populate known networks before forwarded rows in the same report are checked (B2).
	ordered := make([]report.ParsedRow, len(rep.Rows))
	copy(ordered, rep.Rows)
	sort.SliceStable(ordered, func(i, j int) bool {
		// Put SPF+DKIM passing rows first so known sender networks are recorded first.
		iScore := 0
		if ordered[i].EvalSPF == "pass" && ordered[i].EvalDKIM == "pass" {
			iScore = 2
		} else if ordered[i].EvalSPF == "pass" {
			iScore = 1
		}
		jScore := 0
		if ordered[j].EvalSPF == "pass" && ordered[j].EvalDKIM == "pass" {
			jScore = 2
		} else if ordered[j].EvalSPF == "pass" {
			jScore = 1
		}
		return iScore > jScore
	})

	for _, row := range ordered {
		seenIPs[row.SourceIP] = struct{}{}

		// Record any aligned passing DKIM selectors discovered in reports (Section 5).
		for _, d := range row.AuthDKIM {
			if d.Selector != "" && d.Result == "pass" && isAligned(d.Domain, row.HeaderFrom, rep.PublishedADKIM) {
				seenSelectors[d.Selector] = struct{}{}
			}
		}

		var rdnsPtr *store.IPRDNSCache
		if cached, found, rerr := st.GetIPRDNS(ctx, row.SourceIP); rerr == nil && found {
			c := cached
			rdnsPtr = &c
		}

		cls := EvaluateRow(rep.PolicyDomain, rep.PublishedADKIM, rep.PublishedASPF, row, rdnsPtr, known)

		snd, si, _, err := st.GetOrCreateSenderIdentity(ctx, dom.ID, cls.IdentityKey, cls.DefaultName, cls.DefaultDetail, cls.IsMatching, cls.IsForwarded)
		if err != nil {
			return store.Report{}, nil, false, err
		}

		// Record observed selector & network prefix on non-forwarded sender identities (feeds B2).
		if !cls.IsForwarded {
			updateIdentityMeta(ctx, st, si, cls.AlignedSelector, cls.NetworkPrefix)
			known = updateKnownInMemory(known, snd.ID, cls)
		}

		var ptrHost string
		var ptrConf bool
		if rdnsPtr != nil {
			ptrHost = rdnsPtr.PTRHostname
			ptrConf = rdnsPtr.Confirmed
		}

		storeRows = append(storeRows, store.ReportRow{
			DomainID:             dom.ID,
			SenderIdentityID:     si.ID,
			UTCDay:               utcDay,
			SourceIP:             row.SourceIP,
			PTRHostname:          ptrHost,
			PTRConfirmed:         ptrConf,
			MsgCount:             row.Count,
			Disposition:          row.Disposition,
			EvalDKIM:             row.EvalDKIM,
			EvalSPF:              row.EvalSPF,
			DKIMStatus:           cls.DKIMStatus,
			SPFStatus:            cls.SPFStatus,
			DMARCPass:            cls.DMARCPass,
			IsForwarded:          cls.IsForwarded,
			ForwardedViaSenderID: cls.ForwardedViaSenderID,
			OverrideReasonsJSON:  mustJSON(row.OverrideReasons),
			HeaderFrom:           row.HeaderFrom,
			EnvelopeFrom:         row.EnvelopeFrom,
			EnvelopeTo:           row.EnvelopeTo,
			AuthDKIMJSON:         mustJSON(row.AuthDKIM),
			AuthSPFJSON:          mustJSON(row.AuthSPF),
		})
	}

	storedRep, err := st.InsertReportWithRows(ctx, store.Report{
		DomainID:         dom.ID,
		OrgName:          rep.OrgName,
		OrgEmail:         rep.OrgEmail,
		ReportID:         rep.ReportID,
		PolicyDomain:     rep.PolicyDomain,
		BeginTS:          rep.BeginTS,
		EndTS:            rep.EndTS,
		PublishedP:       rep.PublishedP,
		PublishedSP:      rep.PublishedSP,
		PublishedNP:      rep.PublishedNP,
		PublishedADKIM:   rep.PublishedADKIM,
		PublishedASPF:    rep.PublishedASPF,
		PublishedTesting: rep.PublishedTesting,
		PublishedPct:     rep.PublishedPct,
		DiscoveryMethod:  rep.DiscoveryMethod,
		Generator:        rep.Generator,
		SchemaFormat:     rep.SchemaFormat,
	}, storeRows)
	if err != nil {
		if errors.Is(err, store.ErrDuplicate) {
			return store.Report{}, nil, true, nil
		}
		return store.Report{}, nil, false, err
	}

	sortedSelectors := make([]string, 0, len(seenSelectors))
	for sel := range seenSelectors {
		if sel != "selector1" && sel != "selector2" {
			sortedSelectors = append(sortedSelectors, sel)
		}
	}
	sort.Strings(sortedSelectors)
	for _, sel := range sortedSelectors {
		_ = st.AddSelector(ctx, dom.ID, sel, "report")
	}

	var ips []string
	for ip := range seenIPs {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return storedRep, ips, false, nil
}

// RDNSStats summarises a post-import reverse DNS enrichment and regrouping pass (C6 & F1).
type RDNSStats struct {
	LookedUp       int      `json:"lookedUp"`
	SkippedCached  int      `json:"skippedCached"`
	Capped         int      `json:"capped"`
	Confirmed      int      `json:"confirmed"`
	Failed         int      `json:"failed"`
	RegroupedRows  int      `json:"regroupedRows"`
	RemovedSenders int      `json:"removedSenders"`
	FailedIPs      []string `json:"failedIps,omitempty"`
	CappedIPs      []string `json:"cappedIps,omitempty"`
	PendingIPs     []string `json:"pendingIps,omitempty"`
}

// EnrichReverseDNS performs forward-confirmed reverse DNS (FCrDNS) for up to MaxNewRDNSPerUpload (1,000)
// uncached IPs after an import has finished, caches definitive answers (never caching failed lookups),
// regroups affected rows atomically per domain, removes empty senders while preserving user names/merges/decisions,
// and reports any failed or capped IPs so the caller can offer to retry them (C6 & F1).
func EnrichReverseDNS(ctx context.Context, st *store.Store, resolver dnsx.Resolver, ips []string) RDNSStats {
	var stats RDNSStats
	seen := make(map[string]struct{}, len(ips))
	var resolvedIPs []string

	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}

		if _, found, err := st.GetIPRDNS(ctx, ip); err == nil && found {
			stats.SkippedCached++
			continue
		}
		if stats.LookedUp >= limits.MaxNewRDNSPerUpload {
			stats.Capped++
			stats.CappedIPs = append(stats.CappedIPs, ip)
			stats.PendingIPs = append(stats.PendingIPs, ip)
			continue
		}
		stats.LookedUp++

		host, confirmed, transientErr := lookupConfirmedPTR(ctx, resolver, ip)
		if transientErr {
			// F1: Do not cache a failed lookup as a final answer; record for retry.
			stats.Failed++
			stats.FailedIPs = append(stats.FailedIPs, ip)
			stats.PendingIPs = append(stats.PendingIPs, ip)
			continue
		}

		entry := store.IPRDNSCache{
			IP:           ip,
			PTRHostname:  host,
			Confirmed:    confirmed,
			OrgDomain:    OrgBaseDomain(host),
			ProviderName: DetectProviderFromHostname(host),
		}
		if confirmed {
			stats.Confirmed++
		}
		_ = st.UpsertIPRDNS(ctx, entry)
		_ = st.UpdateReportRowPTR(ctx, ip, host, confirmed)
		resolvedIPs = append(resolvedIPs, ip)
	}

	sort.Strings(stats.FailedIPs)
	sort.Strings(stats.CappedIPs)
	sort.Strings(stats.PendingIPs)

	if len(resolvedIPs) > 0 && ctx.Err() == nil {
		regrouped, removed := regroupAffectedDomains(ctx, st, resolvedIPs)
		stats.RegroupedRows = regrouped
		stats.RemovedSenders = removed
	}
	return stats
}

// regroupAffectedDomains re-evaluates affected rows in every domain touched by resolvedIPs
// and commits identity reassignments + empty-sender cleanup in one transaction per domain (F1).
func regroupAffectedDomains(ctx context.Context, st *store.Store, resolvedIPs []string) (int, int) {
	domainIDs, err := st.ListDomainIDsForIPs(ctx, resolvedIPs)
	if err != nil || len(domainIDs) == 0 {
		return 0, 0
	}

	totalRegrouped := 0
	totalRemoved := 0
	for _, domID := range domainIDs {
		if ctx.Err() != nil {
			break
		}
		regrouped, removed, err := regroupDomain(ctx, st, domID)
		if err == nil {
			totalRegrouped += regrouped
			totalRemoved += removed
		}
	}
	return totalRegrouped, totalRemoved
}

func regroupDomain(ctx context.Context, st *store.Store, domainID int64) (int, int, error) {
	reports, err := st.ListReports(ctx, domainID)
	if err != nil {
		return 0, 0, err
	}
	rows, err := st.ListReportRows(ctx, domainID)
	if err != nil || len(rows) == 0 {
		return 0, 0, err
	}

	reportByID := make(map[int64]store.Report, len(reports))
	for _, r := range reports {
		reportByID[r.ID] = r
	}

	ipSet := make(map[string]struct{})
	for _, r := range rows {
		ipSet[r.SourceIP] = struct{}{}
	}
	allIPs := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		allIPs = append(allIPs, ip)
	}
	sort.Strings(allIPs)
	rdnsByIP, err := st.ListIPRDNSBatch(ctx, allIPs)
	if err != nil {
		return 0, 0, err
	}

	known, err := loadKnownSenders(ctx, st, domainID)
	if err != nil {
		return 0, 0, err
	}

	// Process SPF+DKIM passing rows first so newly resolved primary sender networks (such as Microsoft 365)
	// are known before evaluating SPF-failing rows that may be forwarded copies (F1 & B2).
	ordered := make([]store.ReportRow, len(rows))
	copy(ordered, rows)
	sort.SliceStable(ordered, func(i, j int) bool {
		return rowPassOrderScore(ordered[i]) > rowPassOrderScore(ordered[j])
	})

	var updates []store.RowRegroupUpdate
	for _, row := range ordered {
		rep, ok := reportByID[row.ReportID]
		if !ok {
			continue
		}
		parsedRow := reconstructParsedRow(row)
		var rdnsPtr *store.IPRDNSCache
		if c, found := rdnsByIP[row.SourceIP]; found {
			cc := c
			rdnsPtr = &cc
		}
		cls := EvaluateRow(rep.PolicyDomain, rep.PublishedADKIM, rep.PublishedASPF, parsedRow, rdnsPtr, known)

		// Track newly resolved primary matching sender networks in memory during pass 1.
		if !cls.IsForwarded && cls.IsMatching {
			known = updateKnownInMemory(known, 0, cls)
		}

		var ptrHost string
		var ptrConf bool
		if rdnsPtr != nil {
			ptrHost = rdnsPtr.PTRHostname
			ptrConf = rdnsPtr.Confirmed
		}

		var viaIdentKey string
		if cls.IsForwarded && cls.ForwardedViaSenderID == nil && cls.AlignedSelector != "" {
			if strings.EqualFold(cls.AlignedSelector, "selector1") || strings.EqualFold(cls.AlignedSelector, "selector2") {
				viaIdentKey = "provider:m365|match"
			} else if _, ikey := findSelectorOwnerRef(cls.AlignedSelector, cls.NetworkPrefix, known); ikey != "" {
				viaIdentKey = ikey
			}
		}

		updates = append(updates, store.RowRegroupUpdate{
			RowID:                   row.ID,
			OldIdentityID:           row.SenderIdentityID,
			NewIdentityKey:          cls.IdentityKey,
			DefaultName:             cls.DefaultName,
			DefaultDetail:           cls.DefaultDetail,
			IsMatching:              cls.IsMatching,
			IsForwarded:             cls.IsForwarded,
			ForwardedViaSenderID:    cls.ForwardedViaSenderID,
			ForwardedViaIdentityKey: viaIdentKey,
			PTRHostname:             ptrHost,
			PTRConfirmed:            ptrConf,
			AlignedSelector:         cls.AlignedSelector,
			NetworkPrefix:           cls.NetworkPrefix,
		})
	}

	return st.ApplyRegroupedRows(ctx, domainID, updates)
}

func rowPassOrderScore(r store.ReportRow) int {
	if r.EvalSPF == "pass" && r.EvalDKIM == "pass" {
		return 2
	}
	if r.EvalSPF == "pass" {
		return 1
	}
	return 0
}

func reconstructParsedRow(row store.ReportRow) report.ParsedRow {
	var authDKIM []report.AuthDKIM
	var authSPF []report.AuthSPF
	var overrides []report.OverrideReason
	_ = json.Unmarshal([]byte(row.AuthDKIMJSON), &authDKIM)
	_ = json.Unmarshal([]byte(row.AuthSPFJSON), &authSPF)
	_ = json.Unmarshal([]byte(row.OverrideReasonsJSON), &overrides)
	return report.ParsedRow{
		SourceIP:        row.SourceIP,
		Count:           row.MsgCount,
		Disposition:     row.Disposition,
		EvalDKIM:        row.EvalDKIM,
		EvalSPF:         row.EvalSPF,
		OverrideReasons: overrides,
		HeaderFrom:      row.HeaderFrom,
		EnvelopeFrom:    row.EnvelopeFrom,
		EnvelopeTo:      row.EnvelopeTo,
		AuthDKIM:        authDKIM,
		AuthSPF:         authSPF,
	}
}

func lookupConfirmedPTR(ctx context.Context, resolver dnsx.Resolver, ipStr string) (string, bool, bool) {
	arpa, isV4, ok := reverseArpaName(ipStr)
	if !ok {
		return "", false, false
	}
	ptrRes := resolver.QueryDoH(ctx, arpa, dnsx.TypePTR)
	if ptrRes.Outcome == dnsx.OutcomeTempError || ptrRes.Outcome == dnsx.OutcomeStillUpdating {
		return "", false, true
	}
	if ptrRes.Outcome != dnsx.OutcomeOK || len(ptrRes.PTRs) == 0 {
		return "", false, false
	}
	host := ptrRes.PTRs[0]

	// Forward confirmation: query A (for IPv4) or AAAA (for IPv6) and verify ipStr is listed.
	fwdType := dnsx.TypeA
	if !isV4 {
		fwdType = dnsx.TypeAAAA
	}
	fwdRes := resolver.QueryDoH(ctx, host, fwdType)
	if fwdRes.Outcome == dnsx.OutcomeTempError || fwdRes.Outcome == dnsx.OutcomeStillUpdating {
		return "", false, true
	}
	if fwdRes.Outcome != dnsx.OutcomeOK {
		return host, false, false
	}
	targetAddr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return host, false, false
	}
	targetAddr = targetAddr.Unmap()
	for _, ip := range fwdRes.IPs {
		if a, err := netip.ParseAddr(ip); err == nil && a.Unmap() == targetAddr {
			return host, true, false
		}
	}
	return host, false, false
}

func reverseArpaName(ipStr string) (string, bool, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return "", false, false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0]), true, true
	}
	b := addr.As16()
	const hexChars = "0123456789abcdef"
	var parts []string
	for i := len(b) - 1; i >= 0; i-- {
		parts = append(parts, string(hexChars[b[i]&0x0f]), string(hexChars[(b[i]>>4)&0x0f]))
	}
	return strings.Join(parts, ".") + ".ip6.arpa", false, true
}

func loadKnownSenders(ctx context.Context, st *store.Store, domainID int64) ([]KnownSenderRef, error) {
	senders, err := st.ListSenders(ctx, domainID)
	if err != nil {
		return nil, err
	}
	idents, err := st.ListSenderIdentities(ctx, domainID)
	if err != nil {
		return nil, err
	}
	decisions, err := st.ListSenderDecisions(ctx, domainID)
	if err != nil {
		return nil, err
	}

	bySender := make(map[int64]*KnownSenderRef, len(senders))
	orderedIDs := make([]int64, 0, len(senders))
	for _, s := range senders {
		if s.IsForwardedGroup {
			continue
		}
		dec, hasDec := decisions[s.ID]
		bySender[s.ID] = &KnownSenderRef{
			SenderID:       s.ID,
			DisplayName:    s.DisplayName,
			IsMicrosoft365: strings.HasPrefix(s.DisplayName, "Microsoft 365"),
			IsMatching:     s.IsMatching,
			IsGenuine:      hasDec && dec.Classification == "genuine",
			Selectors:      make(map[string]bool),
			Networks:       make(map[string]bool),
		}
		orderedIDs = append(orderedIDs, s.ID)
	}
	for _, si := range idents {
		ref, ok := bySender[si.SenderID]
		if !ok {
			continue
		}
		if ref.IdentityKey == "" {
			ref.IdentityKey = si.IdentityKey
		}
		if strings.HasPrefix(si.IdentityKey, "provider:m365|") || strings.HasPrefix(si.IdentityKey, "provider:m365:") {
			ref.IsMicrosoft365 = true
		}
		var sels []string
		_ = json.Unmarshal([]byte(si.KnownSelectorsJSON), &sels)
		for _, sel := range sels {
			ref.Selectors[strings.ToLower(sel)] = true
		}
		var nets []string
		_ = json.Unmarshal([]byte(si.KnownNetworksJSON), &nets)
		for _, n := range nets {
			ref.Networks[n] = true
		}
	}

	sort.Slice(orderedIDs, func(i, j int) bool { return orderedIDs[i] < orderedIDs[j] })
	out := make([]KnownSenderRef, 0, len(orderedIDs))
	for _, id := range orderedIDs {
		out = append(out, *bySender[id])
	}
	return out, nil
}

func updateIdentityMeta(ctx context.Context, st *store.Store, si store.SenderIdentity, selector, network string) {
	if selector == "" && network == "" {
		return
	}
	var sels, nets []string
	_ = json.Unmarshal([]byte(si.KnownSelectorsJSON), &sels)
	_ = json.Unmarshal([]byte(si.KnownNetworksJSON), &nets)
	changed := false
	if selector != "" && !containsFold(sels, selector) {
		sels = append(sels, strings.ToLower(selector))
		changed = true
	}
	if network != "" && !containsFold(nets, network) {
		nets = append(nets, network)
		changed = true
	}
	if changed {
		_ = st.UpdateSenderIdentityMetadata(ctx, si.ID, mustJSON(sels), mustJSON(nets))
	}
}

func updateKnownInMemory(known []KnownSenderRef, senderID int64, cls RowClassification) []KnownSenderRef {
	for i := range known {
		if (senderID > 0 && known[i].SenderID == senderID) ||
			(senderID == 0 && cls.IdentityKey != "" && known[i].IdentityKey == cls.IdentityKey) {
			if cls.IsMicrosoft365 {
				known[i].IsMicrosoft365 = true
			}
			if cls.AlignedSelector != "" {
				known[i].Selectors[strings.ToLower(cls.AlignedSelector)] = true
			}
			if cls.NetworkPrefix != "" {
				known[i].Networks[cls.NetworkPrefix] = true
			}
			return known
		}
	}
	ref := KnownSenderRef{
		SenderID:       senderID,
		IdentityKey:    cls.IdentityKey,
		DisplayName:    cls.DefaultName,
		IsMicrosoft365: cls.IsMicrosoft365,
		IsMatching:     cls.IsMatching,
		Selectors:      make(map[string]bool),
		Networks:       make(map[string]bool),
	}
	if cls.AlignedSelector != "" {
		ref.Selectors[strings.ToLower(cls.AlignedSelector)] = true
	}
	if cls.NetworkPrefix != "" {
		ref.Networks[cls.NetworkPrefix] = true
	}
	return append(known, ref)
}

func containsFold(slice []string, target string) bool {
	for _, s := range slice {
		if strings.EqualFold(s, target) {
			return true
		}
	}
	return false
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}
