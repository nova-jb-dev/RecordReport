// Package dmarc implements DMARC policy discovery, parsing, validation, and external RUA
// verification according to RFC 9989, RFC 9990, RFC 9991, and RFC 4592.
package dmarc

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/limits"
)

// Finding represents one DMARC or RUA check finding.
type Finding struct {
	Protocol   string // "dmarc" or "rua"
	Level      string // fail, warn, review, note
	Code       string
	Message    string
	ActionHint string
}

// ParsedURI is a parsed mailto/other reporting URI from a rua or ruf tag.
type ParsedURI struct {
	Raw             string `json:"raw"`
	CleanURI        string `json:"cleanUri"`
	Scheme          string `json:"scheme"`
	Address         string `json:"address,omitempty"`
	LocalPart       string `json:"localPart,omitempty"`
	Host            string `json:"host,omitempty"`
	HasObsoleteSize bool   `json:"hasObsoleteSize,omitempty"`
	Valid           bool   `json:"valid"`
}

// Record holds the parsed tags of one DMARC Policy Record (RFC 9989 §4.7–§4.8).
type Record struct {
	Raw          string      `json:"raw"`
	Version      string      `json:"version"`
	P            string      `json:"p"`
	HasP         bool        `json:"hasP"`
	SP           string      `json:"sp"`
	HasSP        bool        `json:"hasSp"`
	NP           string      `json:"np"`
	HasNP        bool        `json:"hasNp"`
	ADKIM        string      `json:"adkim"`
	ASPF         string      `json:"aspf"`
	RUA          []ParsedURI `json:"rua,omitempty"`
	RUF          []ParsedURI `json:"ruf,omitempty"`
	FO           string      `json:"fo"`
	HasFO        bool        `json:"hasFo"`
	T            string      `json:"t"`
	PSD          string      `json:"psd"`
	Pct          *int        `json:"pct,omitempty"`
	HasPct       bool        `json:"hasPct,omitempty"`
	RF           string      `json:"rf,omitempty"`
	HasRF        bool        `json:"hasRf,omitempty"`
	RI           string      `json:"ri,omitempty"`
	HasRI        bool        `json:"hasRi,omitempty"`
	UnknownTags  []string    `json:"unknownTags,omitempty"`
	SyntaxErrors []string    `json:"syntaxErrors,omitempty"`
}

// RUACheck describes the verification outcome for one rua destination address.
type RUACheck struct {
	Address            string `json:"address"`
	LocalPart          string `json:"localPart"`
	ReceivingHost      string `json:"receivingHost"`
	ReceivingOrgDomain string `json:"receivingOrgDomain"`
	SameOrgDomain      bool   `json:"sameOrgDomain"`
	UsualMailbox       bool   `json:"usualMailbox"`
	HasMX              bool   `json:"hasMx"`
	AuthQueryName      string `json:"authQueryName,omitempty"`
	Authorised         bool   `json:"authorised"`
	WildcardExists     bool   `json:"wildcardExists"`
	WildcardTrap       bool   `json:"wildcardTrap"`
	SuggestedAuthHost  string `json:"suggestedAuthHost,omitempty"`
	SuggestedAuthValue string `json:"suggestedAuthValue,omitempty"`
	Confirmed          bool   `json:"confirmed"`
	Status             string `json:"status"` // ok, review, warn
	Reason             string `json:"reason,omitempty"`
}

// ConfirmedDest matches stored confirmed_report_destinations entries.
type ConfirmedDest struct {
	SourceOrgDomain  string
	ReceivingAddress string
	ReceivingDomain  string
	Kind             string // "shared_client" or "accepted_other"
}

// Options configures a DMARC check.
type Options struct {
	UsualMailboxes        []string
	ConfirmedDestinations []ConfirmedDest
	IsParked              bool
}

// Result is the full DMARC evaluation result for a domain.
type Result struct {
	Status          string // ok, warn, rev, fail, err, still_updating
	Route           dnsx.Route
	CachedWarning   bool
	SingleNSWarning bool
	SingleNSDetail  string
	RawRecords      []string
	PolicyDomain    string
	OrgDomain       string
	Inherited       bool
	ManagedByParent string // Non-empty when inherited from parent (B7)
	IsSubdomainOrg  bool   // True when PolicyDomain is below OrgDomain (omit sp/np per Section A)
	EffectivePolicy string // "none", "quarantine", "reject"
	Parsed          *Record
	RUAChecks       []RUACheck
	RUAAllReady     bool // True when at least one RUA exists, all external RUAs are authorised, and no unconfirmed reviews block
	Findings        []Finding
	ErrorDetail     string
}

// ParseRecord parses a raw DNS TXT string as a DMARC record according to RFC 9989 §4.8.
// Returns (rec, true) if the record begins with v=DMARC1 (case-sensitive value, case-insensitive tag).
func ParseRecord(raw string) (Record, bool) {
	rec := Record{Raw: strings.TrimSpace(raw)}
	parts := splitTagList(rec.Raw)
	if len(parts) == 0 {
		return rec, false
	}

	// First tag MUST be v=DMARC1 (RFC 9989 §4.7 & §4.8: "v" case-insensitive, "DMARC1" case-sensitive).
	firstK, firstV, ok := strings.Cut(parts[0], "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(firstK), "v") || strings.TrimSpace(firstV) != "DMARC1" {
		return rec, false
	}
	rec.Version = "DMARC1"

	for _, part := range parts[1:] {
		k, v, hasEq := strings.Cut(part, "=")
		if !hasEq {
			rec.SyntaxErrors = append(rec.SyntaxErrors, fmt.Sprintf("malformed tag %q", part))
			continue
		}
		tag := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		lowVal := strings.ToLower(val)

		switch tag {
		case "p":
			rec.HasP = true
			rec.P = lowVal
		case "sp":
			rec.HasSP = true
			rec.SP = lowVal
		case "np":
			rec.HasNP = true
			rec.NP = lowVal
		case "adkim":
			rec.ADKIM = lowVal
		case "aspf":
			rec.ASPF = lowVal
		case "rua":
			rec.RUA = parseURIList(val)
		case "ruf":
			rec.RUF = parseURIList(val)
		case "fo":
			rec.HasFO = true
			rec.FO = lowVal
		case "t":
			rec.T = lowVal
		case "psd":
			rec.PSD = lowVal
		case "pct":
			rec.HasPct = true
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 || n > 100 {
				rec.SyntaxErrors = append(rec.SyntaxErrors, fmt.Sprintf("invalid pct value %q", val))
			} else {
				rec.Pct = &n
			}
		case "rf":
			rec.HasRF = true
			rec.RF = lowVal
		case "ri":
			rec.HasRI = true
			rec.RI = val
		default:
			rec.UnknownTags = append(rec.UnknownTags, tag)
		}
	}
	return rec, true
}

// Check discovers, parses, and validates the DMARC policy and RUA destinations for fqdn.
func Check(ctx context.Context, resolver dnsx.Resolver, fqdn string, opts Options) Result {
	fqdn = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	res := Result{}

	// Step 1: Query _dmarc.<fqdn> directly.
	directRes := resolver.QueryOwn(ctx, "_dmarc."+fqdn, dnsx.TypeTXT)
	res.Route = directRes.Route
	res.CachedWarning = directRes.CachedWarning
	res.SingleNSWarning = directRes.SingleNSWarning
	res.SingleNSDetail = directRes.SingleNSDetail

	switch directRes.Outcome {
	case dnsx.OutcomeTempError:
		res.Status = "err"
		res.ErrorDetail = directRes.Detail
		return res
	case dnsx.OutcomeStillUpdating:
		res.Status = "still_updating"
		res.ErrorDetail = directRes.Detail
		return res
	}

	directDMARC := extractDMARCRecords(directRes.TXTs)
	if len(directDMARC) > 1 {
		res.Status = "fail"
		res.RawRecords = rawStrings(directDMARC)
		res.Findings = append(res.Findings, Finding{
			Protocol:   "dmarc",
			Level:      "fail",
			Code:       "dmarc_multiple",
			Message:    fmt.Sprintf("%d DMARC records found at _dmarc.%s. Only one is allowed.", len(directDMARC), fqdn),
			ActionHint: "Remove duplicate DMARC TXT records so only one remains.",
		})
		return res
	}

	// Step 2: Run RFC 9989 §4.10 bounded 8-query DNS Tree Walk to determine policy (if inherited) and Organisational Domain.
	walk, walkErrOutcome, walkErrDetail := treeWalk(ctx, resolver, fqdn, directDMARC)
	if walkErrOutcome == dnsx.OutcomeTempError {
		res.Status = "err"
		res.ErrorDetail = walkErrDetail
		return res
	}
	if walkErrOutcome == dnsx.OutcomeStillUpdating {
		res.Status = "still_updating"
		res.ErrorDetail = walkErrDetail
		return res
	}

	var activeRec *Record
	if len(directDMARC) == 1 {
		rec := directDMARC[0]
		activeRec = &rec
		res.PolicyDomain = fqdn
		res.Inherited = false
		res.RawRecords = []string{rec.Raw}
	} else if walk.policyDomain != "" && walk.policyRecord != nil {
		rec := *walk.policyRecord
		activeRec = &rec
		res.PolicyDomain = walk.policyDomain
		res.Inherited = true
		res.ManagedByParent = walk.policyDomain
		res.RawRecords = []string{rec.Raw}
	}

	if activeRec == nil {
		res.Status = "fail"
		res.OrgDomain = walk.orgDomain
		if res.OrgDomain == "" {
			res.OrgDomain = fqdn
		}
		res.Findings = append(res.Findings, Finding{
			Protocol:   "dmarc",
			Level:      "fail",
			Code:       "dmarc_missing",
			Message:    "No DMARC record applies to this domain.",
			ActionHint: fmt.Sprintf("Publish a TXT record at _dmarc.%s starting with v=DMARC1; p=none; rua=mailto:%s", fqdn, formatDefaultRUAAddress(opts.UsualMailboxes, fqdn)),
		})
		return res
	}

	res.OrgDomain = walk.orgDomain
	if res.OrgDomain == "" {
		res.OrgDomain = res.PolicyDomain
	}
	res.IsSubdomainOrg = res.PolicyDomain != res.OrgDomain
	res.Parsed = activeRec

	// Step 3: Validate tags according to Section 5 and RFC 9989.
	hasFail := false

	if len(activeRec.SyntaxErrors) > 0 {
		hasFail = true
		res.Findings = append(res.Findings, Finding{
			Protocol:   "dmarc",
			Level:      "fail",
			Code:       "dmarc_syntax",
			Message:    fmt.Sprintf("DMARC record has syntax errors: %s.", strings.Join(activeRec.SyntaxErrors, "; ")),
			ActionHint: "Fix the invalid tags in the DMARC TXT record.",
		})
	}

	// Validate p, sp, np values strictly (Section 5: misspelt values are Fail).
	validPolicies := map[string]bool{"none": true, "quarantine": true, "reject": true}
	if activeRec.HasP && !validPolicies[activeRec.P] {
		hasFail = true
		res.Findings = append(res.Findings, Finding{
			Protocol:   "dmarc",
			Level:      "fail",
			Code:       "dmarc_invalid_p",
			Message:    fmt.Sprintf("Invalid DMARC policy p=%q (must be none, quarantine, or reject).", activeRec.P),
			ActionHint: "Correct the p= tag spelling; receivers ignore invalid policy values.",
		})
	}
	if activeRec.HasSP && !validPolicies[activeRec.SP] {
		hasFail = true
		res.Findings = append(res.Findings, Finding{
			Protocol:   "dmarc",
			Level:      "fail",
			Code:       "dmarc_invalid_sp",
			Message:    fmt.Sprintf("Invalid subdomain policy sp=%q (must be none, quarantine, or reject).", activeRec.SP),
			ActionHint: "Correct the sp= tag value.",
		})
	}
	if activeRec.HasNP && !validPolicies[activeRec.NP] {
		hasFail = true
		res.Findings = append(res.Findings, Finding{
			Protocol:   "dmarc",
			Level:      "fail",
			Code:       "dmarc_invalid_np",
			Message:    fmt.Sprintf("Invalid non-existent subdomain policy np=%q (must be none, quarantine, or reject).", activeRec.NP),
			ActionHint: "Correct the np= tag value.",
		})
	}
	if activeRec.ADKIM != "" && activeRec.ADKIM != "r" && activeRec.ADKIM != "s" {
		hasFail = true
		res.Findings = append(res.Findings, Finding{
			Protocol: "dmarc", Level: "fail", Code: "dmarc_invalid_adkim",
			Message: fmt.Sprintf("Invalid adkim=%q (must be r or s).", activeRec.ADKIM), ActionHint: "Fix or remove adkim.",
		})
	}
	if activeRec.ASPF != "" && activeRec.ASPF != "r" && activeRec.ASPF != "s" {
		hasFail = true
		res.Findings = append(res.Findings, Finding{
			Protocol: "dmarc", Level: "fail", Code: "dmarc_invalid_aspf",
			Message: fmt.Sprintf("Invalid aspf=%q (must be r or s).", activeRec.ASPF), ActionHint: "Fix or remove aspf.",
		})
	}
	if activeRec.T != "" && activeRec.T != "y" && activeRec.T != "n" {
		hasFail = true
		res.Findings = append(res.Findings, Finding{
			Protocol: "dmarc", Level: "fail", Code: "dmarc_invalid_t",
			Message: fmt.Sprintf("Invalid testing flag t=%q (must be y or n).", activeRec.T), ActionHint: "Remove t= or set t=n for live enforcement.",
		})
	}
	if activeRec.PSD != "" && activeRec.PSD != "y" && activeRec.PSD != "n" && activeRec.PSD != "u" {
		hasFail = true
		res.Findings = append(res.Findings, Finding{
			Protocol: "dmarc", Level: "fail", Code: "dmarc_invalid_psd",
			Message: fmt.Sprintf("Invalid psd=%q (must be y, n, or u).", activeRec.PSD), ActionHint: "Fix or remove psd.",
		})
	}

	hasValidRUA := false
	for _, u := range activeRec.RUA {
		if u.Valid {
			hasValidRUA = true
			break
		}
	}

	// Missing p tag handling (Section 5 & RFC 9989 §4.10.1).
	if !activeRec.HasP {
		if hasValidRUA {
			res.EffectivePolicy = "none"
			res.Findings = append(res.Findings, Finding{
				Protocol:   "dmarc",
				Level:      "warn",
				Code:       "dmarc_missing_p_with_rua",
				Message:    "DMARC record has no p= tag; because rua is valid, receivers treat it as p=none.",
				ActionHint: "Add an explicit p=none tag to the DMARC record.",
			})
		} else {
			hasFail = true
			res.Findings = append(res.Findings, Finding{
				Protocol:   "dmarc",
				Level:      "fail",
				Code:       "dmarc_missing_p",
				Message:    "DMARC record has no p= tag and no valid rua address, so receivers ignore it.",
				ActionHint: "Add p=none and a valid rua=mailto:... address.",
			})
		}
	} else if validPolicies[activeRec.P] {
		if res.Inherited && activeRec.HasSP && validPolicies[activeRec.SP] {
			res.EffectivePolicy = activeRec.SP
		} else {
			res.EffectivePolicy = activeRec.P
		}
	}

	if opts.IsParked && !hasFail && res.EffectivePolicy != "reject" {
		res.Findings = append(res.Findings, Finding{
			Protocol:   "dmarc",
			Level:      "warn",
			Code:       "dmarc_parked_not_reject",
			Message:    fmt.Sprintf("Parked domain is at p=%s instead of p=reject.", res.EffectivePolicy),
			ActionHint: "Parked domains send no email and can move straight to p=reject.",
		})
	}

	if res.Inherited {
		res.Findings = append(res.Findings, Finding{
			Protocol:   "dmarc",
			Level:      "note",
			Code:       "dmarc_inherited",
			Message:    fmt.Sprintf("Managed by %s: this subdomain has no DMARC record of its own and inherits p=%s.", res.ManagedByParent, res.EffectivePolicy),
			ActionHint: fmt.Sprintf("Manage DMARC policy changes on %s.", res.ManagedByParent),
		})
	}

	// Policy warnings & notes.
	if !hasFail {
		if res.EffectivePolicy == "none" {
			res.Findings = append(res.Findings, Finding{
				Protocol:   "dmarc",
				Level:      "warn",
				Code:       "dmarc_p_none",
				Message:    "Policy is p=none, so failing mail is still delivered.",
				ActionHint: "Monitor reports, fix genuine senders, then move to quarantine.",
			})
		}
		if !res.Inherited && !res.IsSubdomainOrg {
			if activeRec.HasSP && validPolicies[activeRec.SP] && policyStrength(activeRec.SP) < policyStrength(activeRec.P) {
				res.Findings = append(res.Findings, Finding{
					Protocol:   "dmarc",
					Level:      "warn",
					Code:       "dmarc_sp_weaker",
					Message:    fmt.Sprintf("Subdomain policy sp=%s is weaker than p=%s.", activeRec.SP, activeRec.P),
					ActionHint: fmt.Sprintf("Set sp=%s so subdomains have the same protection.", activeRec.P),
				})
			}
			if activeRec.HasNP && validPolicies[activeRec.NP] && policyStrength(activeRec.NP) < policyStrength(activeRec.P) {
				res.Findings = append(res.Findings, Finding{
					Protocol:   "dmarc",
					Level:      "warn",
					Code:       "dmarc_np_weaker",
					Message:    fmt.Sprintf("Non-existent subdomain policy np=%s is weaker than p=%s.", activeRec.NP, activeRec.P),
					ActionHint: fmt.Sprintf("Set np=%s to block spoofing of non-existent subdomains.", activeRec.P),
				})
			}
			if !activeRec.HasSP {
				res.Findings = append(res.Findings, Finding{
					Protocol: "dmarc",
					Level:    "note",
					Code:     "dmarc_sp_blank",
					Message:  "sp is blank, so subdomains follow p.",
				})
			}
		}

		if activeRec.T == "y" {
			res.Findings = append(res.Findings, Finding{
				Protocol:   "dmarc",
				Level:      "warn",
				Code:       "dmarc_testing_mode",
				Message:    "Testing mode (t=y) is enabled, so receivers soften enforcement by one level.",
				ActionHint: "Remove t=y when you are ready for full enforcement.",
			})
		}

		if activeRec.HasPct && activeRec.Pct != nil && *activeRec.Pct < 100 {
			res.Findings = append(res.Findings, Finding{
				Protocol:   "dmarc",
				Level:      "warn",
				Code:       "dmarc_pct_below_100",
				Message:    fmt.Sprintf("pct=%d is below 100. Older receivers apply policy to fewer messages, while RFC 9989 receivers ignore pct completely.", *activeRec.Pct),
				ActionHint: "Remove the historic pct tag on your next record update.",
			})
		}

		var removed []string
		if activeRec.HasPct {
			removed = append(removed, "pct")
		}
		if activeRec.HasRF {
			removed = append(removed, "rf")
		}
		if activeRec.HasRI {
			removed = append(removed, "ri")
		}
		if len(removed) > 0 {
			res.Findings = append(res.Findings, Finding{
				Protocol:   "dmarc",
				Level:      "note",
				Code:       "dmarc_removed_tags",
				Message:    fmt.Sprintf("Historic tag(s) present (%s): RFC 9989 removed them and compliant receivers ignore them.", strings.Join(removed, ", ")),
				ActionHint: "They will be dropped automatically in the next suggested record.",
			})
		}

		hasObsoleteSize := false
		for _, u := range append(append([]ParsedURI(nil), activeRec.RUA...), activeRec.RUF...) {
			if u.HasObsoleteSize {
				hasObsoleteSize = true
				break
			}
		}
		if hasObsoleteSize {
			res.Findings = append(res.Findings, Finding{
				Protocol:   "dmarc",
				Level:      "note",
				Code:       "dmarc_obsolete_uri_size",
				Message:    "A reporting URI includes a !size suffix, which RFC 9989 made obsolete.",
				ActionHint: "The size suffix will be dropped automatically in the next suggested record.",
			})
		}

		if activeRec.HasFO && len(activeRec.RUF) == 0 {
			res.Findings = append(res.Findings, Finding{
				Protocol: "dmarc",
				Level:    "note",
				Code:     "dmarc_fo_without_ruf",
				Message:  "fo= is set without a ruf= address; receivers ignore fo= unless failure reporting is requested.",
			})
		}
	}

	// Step 4: Evaluate RUA destinations (Section 5 & RFC 9990 §4).
	if len(activeRec.RUA) == 0 || !hasValidRUA {
		res.RUAAllReady = false
		res.Findings = append(res.Findings, Finding{
			Protocol:   "rua",
			Level:      "warn",
			Code:       "dmarc_no_rua",
			Message:    "No valid rua address is set, so no aggregate reports will be sent.",
			ActionHint: fmt.Sprintf("Add rua=mailto:%s to receive DMARC reports.", formatDefaultRUAAddress(opts.UsualMailboxes, res.PolicyDomain)),
		})
	} else {
		usual := normaliseUsualMailboxes(opts.UsualMailboxes)
		allReady := true
		for _, uri := range activeRec.RUA {
			if !uri.Valid || uri.Scheme != "mailto" {
				continue
			}
			rc := verifyRUADestination(ctx, resolver, res.PolicyDomain, res.OrgDomain, uri, usual, opts.ConfirmedDestinations)
			res.RUAChecks = append(res.RUAChecks, rc)
			switch rc.Status {
			case "err":
				allReady = false
				res.Findings = append(res.Findings, Finding{
					Protocol:   "rua",
					Level:      "warn",
					Code:       "rua_lookup_error",
					Message:    rc.Reason,
					ActionHint: "Recheck later to confirm this report destination.",
				})
			case "warn":
				allReady = false
				hint := fmt.Sprintf("Check DNS for %s.", rc.ReceivingHost)
				if rc.WildcardTrap && rc.SuggestedAuthHost != "" {
					hint = fmt.Sprintf("Add TXT record %s = %s on %s.", rc.SuggestedAuthHost, rc.SuggestedAuthValue, rc.ReceivingHost)
				} else if !rc.Authorised && !rc.SameOrgDomain && rc.SuggestedAuthHost != "" {
					hint = fmt.Sprintf("Add TXT record %s = %s on %s.", rc.SuggestedAuthHost, rc.SuggestedAuthValue, rc.ReceivingHost)
				}
				res.Findings = append(res.Findings, Finding{
					Protocol:   "rua",
					Level:      "warn",
					Code:       "rua_warn",
					Message:    rc.Reason,
					ActionHint: hint,
				})
			case "review":
				allReady = false
				res.Findings = append(res.Findings, Finding{
					Protocol:   "rua",
					Level:      "review",
					Code:       "rua_review",
					Message:    rc.Reason,
					ActionHint: "Confirm this reporting destination on the Domain screen.",
				})
			}
		}
		res.RUAAllReady = allReady && len(res.RUAChecks) > 0
	}

	// Determine final DMARC badge status (ok, warn, rev, fail).
	switch {
	case hasFail:
		res.Status = "fail"
	case hasFindingLevel(res.Findings, "warn"):
		res.Status = "warn"
	case hasFindingLevel(res.Findings, "review"):
		res.Status = "rev"
	default:
		res.Status = "ok"
	}
	return res
}

type walkResult struct {
	policyDomain string
	policyRecord *Record
	orgDomain    string
}

type walkStep struct {
	domain string
	record Record
}

// treeWalk implements RFC 9989 §4.10 (8-query cap) & §4.10.2 (Organisational Domain selection).
func treeWalk(ctx context.Context, resolver dnsx.Resolver, fqdn string, directDMARC []Record) (walkResult, dnsx.Outcome, string) {
	var found []walkStep
	queriesUsed := 1 // _dmarc.<fqdn> was already queried

	if len(directDMARC) == 1 {
		found = append(found, walkStep{domain: fqdn, record: directDMARC[0]})
		if directDMARC[0].PSD == "n" || directDMARC[0].PSD == "y" {
			return resolveWalkSelection(fqdn, found), dnsx.OutcomeOK, ""
		}
	}

	labels := strings.Split(fqdn, ".")
	// RFC 9989 §4.10 step 4: if x < 8, drop leftmost 1 label; if x >= 8, drop until 7 labels remain.
	startIdx := 1
	if len(labels) >= 8 {
		startIdx = len(labels) - 7
	}

	for i := startIdx; i < len(labels) && queriesUsed < limits.MaxDMARCTreeWalk; i++ {
		target := strings.Join(labels[i:], ".")
		queriesUsed++
		qRes := resolver.QueryOwn(ctx, "_dmarc."+target, dnsx.TypeTXT)
		if qRes.Outcome == dnsx.OutcomeTempError || qRes.Outcome == dnsx.OutcomeStillUpdating {
			// If we didn't find a policy yet, report transient error cleanly.
			if len(found) == 0 {
				return walkResult{}, qRes.Outcome, qRes.Detail
			}
			break
		}
		if qRes.Outcome != dnsx.OutcomeOK {
			continue
		}
		recs := extractDMARCRecords(qRes.TXTs)
		// RFC 9989 §4.10 step 6: multiple DMARC records at an ancestor are all discarded.
		if len(recs) != 1 {
			continue
		}
		found = append(found, walkStep{domain: target, record: recs[0]})
		if recs[0].PSD == "n" || recs[0].PSD == "y" {
			break
		}
	}

	return resolveWalkSelection(fqdn, found), dnsx.OutcomeOK, ""
}

func resolveWalkSelection(startDomain string, found []walkStep) walkResult {
	if len(found) == 0 {
		return walkResult{orgDomain: startDomain}
	}
	// RFC 9989 §4.10.2: iterate found valid DMARC records from longest to shortest (which is the order collected).
	var orgDomain string
	for _, step := range found {
		if step.record.PSD == "n" {
			orgDomain = step.domain
			break
		}
		if step.record.PSD == "y" && step.domain != startDomain {
			orgDomain = oneLabelBelow(startDomain, step.domain)
			break
		}
	}
	if orgDomain == "" {
		// Rule 3: record with fewest labels.
		orgDomain = found[len(found)-1].domain
	}

	// RFC 9989 §4.10.1 policy precedence: Author Domain > Organisational Domain > PSD.
	var policyDom string
	var policyRec *Record
	for i := range found {
		if found[i].domain == startDomain {
			policyDom = found[i].domain
			r := found[i].record
			policyRec = &r
			break
		}
	}
	if policyRec == nil {
		for i := range found {
			if found[i].domain == orgDomain {
				policyDom = found[i].domain
				r := found[i].record
				policyRec = &r
				break
			}
		}
	}
	if policyRec == nil {
		// Fallback to PSD policy record if found.
		r := found[len(found)-1].record
		policyDom = found[len(found)-1].domain
		policyRec = &r
	}

	return walkResult{
		policyDomain: policyDom,
		policyRecord: policyRec,
		orgDomain:    orgDomain,
	}
}

// FindOrgDomain runs RFC 9989 §4.10.2 Tree Walk to determine a domain's Organisational Domain.
func FindOrgDomain(ctx context.Context, resolver dnsx.Resolver, fqdn string) string {
	fqdn = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if fqdn == "" {
		return ""
	}
	first := resolver.QuerySingle(ctx, "_dmarc."+fqdn, dnsx.TypeTXT)
	var direct []Record
	if first.Outcome == dnsx.OutcomeOK {
		recs := extractDMARCRecords(first.TXTs)
		if len(recs) == 1 {
			direct = recs
		}
	}
	var found []walkStep
	queriesUsed := 1
	if len(direct) == 1 {
		found = append(found, walkStep{domain: fqdn, record: direct[0]})
		if direct[0].PSD == "n" || direct[0].PSD == "y" {
			return resolveWalkSelection(fqdn, found).orgDomain
		}
	}
	labels := strings.Split(fqdn, ".")
	startIdx := 1
	if len(labels) >= 8 {
		startIdx = len(labels) - 7
	}
	for i := startIdx; i < len(labels) && queriesUsed < limits.MaxDMARCTreeWalk; i++ {
		target := strings.Join(labels[i:], ".")
		queriesUsed++
		qRes := resolver.QuerySingle(ctx, "_dmarc."+target, dnsx.TypeTXT)
		if qRes.Outcome != dnsx.OutcomeOK {
			continue
		}
		recs := extractDMARCRecords(qRes.TXTs)
		if len(recs) != 1 {
			continue
		}
		found = append(found, walkStep{domain: target, record: recs[0]})
		if recs[0].PSD == "n" || recs[0].PSD == "y" {
			break
		}
	}
	return resolveWalkSelection(fqdn, found).orgDomain
}

func oneLabelBelow(child, ancestor string) string {
	if child == ancestor || !strings.HasSuffix(child, "."+ancestor) {
		return child
	}
	prefix := strings.TrimSuffix(child, "."+ancestor)
	parts := strings.Split(prefix, ".")
	return parts[len(parts)-1] + "." + ancestor
}

func verifyRUADestination(ctx context.Context, resolver dnsx.Resolver, policyDomain, sourceOrg string, uri ParsedURI, usual map[string]bool, confirmed []ConfirmedDest) RUACheck {
	rc := RUACheck{
		Address:       uri.Address,
		LocalPart:     uri.LocalPart,
		ReceivingHost: uri.Host,
		UsualMailbox:  usual[uri.LocalPart],
	}

	// Check MX on receiving domain (Section 5 & F6).
	mxRes := resolver.QueryOwn(ctx, uri.Host, dnsx.TypeMX)
	if mxRes.Outcome == dnsx.OutcomeStillUpdating {
		rc.Status = "err"
		rc.Reason = fmt.Sprintf("Couldn't check MX for report domain %s because its nameservers are still updating.", uri.Host)
		return rc
	}
	if mxRes.Outcome == dnsx.OutcomeTempError {
		rc.Status = "err"
		rc.Reason = fmt.Sprintf("Couldn't check MX for report domain %s (%s).", uri.Host, mxRes.Detail)
		return rc
	}
	rc.HasMX = mxRes.Outcome == dnsx.OutcomeOK && len(mxRes.MXs) > 0

	rc.ReceivingOrgDomain = FindOrgDomain(ctx, resolver, uri.Host)
	rc.SameOrgDomain = strings.EqualFold(sourceOrg, rc.ReceivingOrgDomain)

	if !rc.HasMX {
		rc.Status = "warn"
		rc.Reason = fmt.Sprintf("Receiving domain %s for %s has no MX record, so reports cannot be delivered.", uri.Host, uri.Address)
		return rc
	}

	if rc.SameOrgDomain {
		rc.Authorised = true
		if rc.UsualMailbox {
			rc.Status = "ok"
			return rc
		}
		if isConfirmed(confirmed, sourceOrg, uri.Address, uri.Host, "accepted_other") {
			rc.Confirmed = true
			rc.Status = "ok"
			return rc
		}
		rc.Status = "review"
		rc.Reason = fmt.Sprintf("Reports go to %s (not one of the usual mailboxes). Confirm you expect reports there.", uri.Address)
		return rc
	}

	// External destination verification per RFC 9990 §4 (using Policy Domain per Section A & RFC 9990 §4 Step 3).
	authName := policyDomain + "._report._dmarc." + uri.Host
	rc.AuthQueryName = authName
	rc.SuggestedAuthHost = authName
	rc.SuggestedAuthValue = "v=DMARC1"

	// RFC 9990 §4 Step 4: DNS name length cap (253 octets).
	if len(authName) > limits.MaxDomainNameLength {
		rc.Authorised = false
		rc.Status = "warn"
		rc.Reason = fmt.Sprintf("External report verification name %s exceeds 253 characters (RFC 9990 §4), so reports are dropped.", authName)
		return rc
	}

	authRes := resolver.QueryOwn(ctx, authName, dnsx.TypeTXT)
	// F6: Never report a failed or still-updating _report._dmarc lookup as "reports are being dropped".
	if authRes.Outcome == dnsx.OutcomeStillUpdating {
		rc.Authorised = false
		rc.Status = "err"
		rc.Reason = fmt.Sprintf("Couldn't check external report authorisation at %s because its nameservers are still updating.", authName)
		return rc
	}
	if authRes.Outcome == dnsx.OutcomeTempError {
		rc.Authorised = false
		rc.Status = "err"
		rc.Reason = fmt.Sprintf("Couldn't check external report authorisation at %s (%s).", authName, authRes.Detail)
		return rc
	}
	validAuthRecs := extractDMARCRecords(authRes.TXTs)

	// Check literal wildcard *._report._dmarc.<destination-host> (Section 5).
	wcRes := resolver.QueryOwn(ctx, "*._report._dmarc."+uri.Host, dnsx.TypeTXT)
	rc.WildcardExists = len(extractDMARCRecords(wcRes.TXTs)) > 0

	if len(validAuthRecs) > 0 {
		// Check RFC 9990 §4 Step 9: if _report._dmarc contains a rua= override pointing to another host,
		// receivers MUST NOT send reports to either URI.
		invalidOverride := false
		for _, ar := range validAuthRecs {
			for _, ov := range ar.RUA {
				if ov.Valid && ov.Host != "" && !strings.EqualFold(ov.Host, uri.Host) {
					invalidOverride = true
					break
				}
			}
		}
		if invalidOverride {
			rc.Authorised = false
			rc.Status = "warn"
			rc.Reason = fmt.Sprintf("Authorisation record at %s overrides rua to a different host, which causes receivers to drop reports (RFC 9990 §4).", authName)
			return rc
		}
		rc.Authorised = true
	}

	if !rc.Authorised {
		rc.Status = "warn"
		if rc.WildcardExists {
			rc.WildcardTrap = true
			rc.Reason = fmt.Sprintf("Reports to %s are being dropped. %s has a wildcard at *._report._dmarc.%s, but another specific record under that tree stopped the wildcard covering %s (RFC 4592).", uri.Address, uri.Host, uri.Host, policyDomain)
		} else {
			rc.Reason = fmt.Sprintf("Reports to %s are being dropped. %s has not authorised reports for %s.", uri.Address, uri.Host, policyDomain)
		}
		return rc
	}

	// Authorised external destination: check remembered approvals.
	if rc.UsualMailbox {
		if isConfirmed(confirmed, sourceOrg, uri.Address, uri.Host, "shared_client") {
			rc.Confirmed = true
			rc.Status = "ok"
			return rc
		}
		rc.Status = "review"
		rc.Reason = fmt.Sprintf("Reports go to %s. %s has authorised it, but confirm it belongs to the same client.", uri.Address, uri.Host)
		return rc
	}

	if isConfirmed(confirmed, sourceOrg, uri.Address, uri.Host, "accepted_other") {
		rc.Confirmed = true
		rc.Status = "ok"
		return rc
	}
	rc.Status = "review"
	rc.Reason = fmt.Sprintf("Reports go to %s (third-party or non-standard mailbox). Confirm you accept it.", uri.Address)
	return rc
}

func isConfirmed(list []ConfirmedDest, sourceOrg, addr, host, kind string) bool {
	for _, c := range list {
		if c.Kind != kind {
			continue
		}
		if !strings.EqualFold(c.SourceOrgDomain, sourceOrg) {
			continue
		}
		if kind == "shared_client" && strings.EqualFold(c.ReceivingDomain, host) && (c.ReceivingAddress == "" || strings.EqualFold(c.ReceivingAddress, addr)) {
			return true
		}
		if kind == "accepted_other" && strings.EqualFold(c.ReceivingAddress, addr) {
			return true
		}
	}
	return false
}

func extractDMARCRecords(txts []string) []Record {
	var out []Record
	for _, t := range txts {
		if rec, ok := ParseRecord(t); ok {
			out = append(out, rec)
		}
	}
	return out
}

func rawStrings(recs []Record) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = r.Raw
	}
	return out
}

func splitTagList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseURIList(val string) []ParsedURI {
	var out []ParsedURI
	for _, item := range strings.Split(val, ",") {
		raw := strings.TrimSpace(item)
		if raw == "" {
			continue
		}
		pu := ParsedURI{Raw: raw}
		clean := raw
		if bang := strings.LastIndexByte(raw, '!'); bang > 0 {
			suffix := strings.ToLower(raw[bang+1:])
			if isObsoleteReportSize(suffix) {
				pu.HasObsoleteSize = true
				clean = raw[:bang]
			}
		}
		pu.CleanURI = clean
		u, err := url.Parse(clean)
		if err != nil || u.Scheme == "" {
			out = append(out, pu)
			continue
		}
		pu.Scheme = strings.ToLower(u.Scheme)
		if pu.Scheme == "mailto" {
			addr := strings.TrimSpace(u.Opaque)
			if addr == "" {
				addr = strings.TrimPrefix(clean, "mailto:")
			}
			if decoded, err := url.PathUnescape(addr); err == nil {
				addr = decoded
			}
			local, host, ok := strings.Cut(addr, "@")
			host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
			local = strings.ToLower(strings.TrimSpace(local))
			if ok && local != "" && host != "" && strings.Contains(host, ".") {
				pu.Address = local + "@" + host
				pu.LocalPart = local
				pu.Host = host
				pu.Valid = true
			}
		} else if u.Host != "" {
			pu.Host = strings.ToLower(u.Hostname())
			pu.Valid = true
		}
		out = append(out, pu)
	}
	return out
}

func isObsoleteReportSize(s string) bool {
	if s == "" {
		return false
	}
	last := s[len(s)-1]
	digits := s
	if last == 'k' || last == 'm' || last == 'g' || last == 't' {
		digits = s[:len(s)-1]
	}
	if digits == "" {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

func formatDefaultRUAAddress(usual []string, domain string) string {
	first := ""
	for _, s := range usual {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			first = s
			break
		}
	}
	if first == "" {
		first = "quarantine"
	}
	if strings.Contains(first, "@") {
		return first
	}
	return first + "@" + domain
}

func normaliseUsualMailboxes(list []string) map[string]bool {
	if len(list) == 0 {
		list = []string{"quarantine", "dmarcreports"}
	}
	m := make(map[string]bool, len(list))
	for _, s := range list {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			m[s] = true
		}
	}
	return m
}

func policyStrength(p string) int {
	switch p {
	case "none":
		return 1
	case "quarantine":
		return 2
	case "reject":
		return 3
	default:
		return 0
	}
}

func hasFindingLevel(findings []Finding, level string) bool {
	for _, f := range findings {
		if f.Level == level {
			return true
		}
	}
	return false
}
