package stage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/nova-jb-dev/RecordReport/internal/check"
	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/dmarc"
	"github.com/nova-jb-dev/RecordReport/internal/dnsx"
	"github.com/nova-jb-dev/RecordReport/internal/review"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// BuildNextRecord builds the exact next DMARC record for moving dom to targetStage using the default mailbox.
func BuildNextRecord(
	ctx context.Context,
	resolver dnsx.Resolver,
	dom store.Domain,
	current dmarc.Record,
	isSubdomainOrg bool,
	targetStage string,
	genuineSubdomains []string,
) SuggestedRecord {
	return BuildNextRecordWithMailbox(ctx, resolver, dom, current, isSubdomainOrg, targetStage, genuineSubdomains, "")
}

// BuildNextRecordWithMailbox builds the exact next DMARC record for moving dom to targetStage,
// using defaultMailbox (the first usual mailbox in Settings) whenever no valid rua address exists yet.
func BuildNextRecordWithMailbox(
	ctx context.Context,
	resolver dnsx.Resolver,
	dom store.Domain,
	current dmarc.Record,
	isSubdomainOrg bool,
	targetStage string,
	genuineSubdomains []string,
	defaultMailbox string,
) SuggestedRecord {
	targetPolicy := PolicyForStage(targetStage)
	if targetPolicy == "" {
		targetPolicy = "none"
	}

	suggested := SuggestedRecord{
		Host:         "_dmarc." + dom.FQDN,
		TargetStage:  targetStage,
		TargetPolicy: targetPolicy,
	}
	if dom.IsParked {
		suggested.SPFRecord = "v=spf1 -all"
	}

	parts := make([]RecordPart, 0, 8)
	addPart := func(tag, val string) {
		parts = append(parts, RecordPart{
			Tag:   tag,
			Value: val,
			Raw:   tag + "=" + val,
		})
	}

	addPart("v", "DMARC1")
	addPart("p", targetPolicy)

	if !isSubdomainOrg {
		addPart("sp", targetPolicy)

		if targetPolicy == "reject" {
			includeNP := true
			if !dom.IsParked {
				includeNP, suggested.NPOmittedReason = checkNPSubdomains(ctx, resolver, dom.FQDN, genuineSubdomains)
			}
			if includeNP {
				addPart("np", "reject")
			}
		}
	} else if targetPolicy == "reject" {
		suggested.NPOmittedReason = "Omitted sp and np because this domain is below its organisational domain (RFC 9989 §4.7)."
	}

	// Preserve existing valid RUA addresses, stripping obsolete !size suffixes (Section A).
	var ruaVals []string
	for _, u := range current.RUA {
		if u.Valid && u.CleanURI != "" {
			ruaVals = append(ruaVals, u.CleanURI)
		}
	}
	if len(ruaVals) == 0 {
		mb := strings.ToLower(strings.TrimSpace(defaultMailbox))
		if mb == "" {
			mb = "quarantine"
		}
		if strings.Contains(mb, "@") {
			ruaVals = []string{"mailto:" + mb}
		} else {
			ruaVals = []string{"mailto:" + mb + "@" + dom.FQDN}
		}
	}
	addPart("rua", strings.Join(ruaVals, ","))

	// Preserve existing adkim, aspf, ruf (stripped of !size), and fo tags.
	if current.ADKIM == "r" || current.ADKIM == "s" {
		addPart("adkim", current.ADKIM)
	}
	if current.ASPF == "r" || current.ASPF == "s" {
		addPart("aspf", current.ASPF)
	}
	var rufVals []string
	for _, u := range current.RUF {
		if u.Valid && u.CleanURI != "" {
			rufVals = append(rufVals, u.CleanURI)
		}
	}
	if len(rufVals) > 0 {
		addPart("ruf", strings.Join(rufVals, ","))
	}
	if current.HasFO && current.FO != "" {
		addPart("fo", current.FO)
	}

	rawParts := make([]string, len(parts))
	for i, p := range parts {
		rawParts[i] = p.Raw
	}
	suggested.Value = strings.Join(rawParts, "; ")
	suggested.Parts = ComputePartsAgainstLive(suggested.Value, current, current.Version == "DMARC1")
	if parsed, ok := dmarc.ParseRecord(suggested.Value); ok {
		suggested.Expected = parsed
	}
	return suggested
}

// ComputePartsAgainstLive splits recordValue into tags and marks Changed=true strictly when a tag
// differs from the current live DMARC record (or when no valid live DMARC record exists).
func ComputePartsAgainstLive(recordValue string, current dmarc.Record, hasCurrent bool) []RecordPart {
	liveOK := hasCurrent && current.Version == "DMARC1"
	var parts []RecordPart
	for _, seg := range strings.Split(recordValue, ";") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		tag, val, _ := strings.Cut(seg, "=")
		tag = strings.ToLower(strings.TrimSpace(tag))
		val = strings.TrimSpace(val)

		changed := true
		if liveOK {
			switch tag {
			case "v":
				changed = current.Version != val
			case "p":
				changed = !current.HasP || !strings.EqualFold(current.P, val)
			case "sp":
				changed = !current.HasSP || !strings.EqualFold(current.SP, val)
			case "np":
				changed = !current.HasNP || !strings.EqualFold(current.NP, val)
			case "adkim":
				changed = !strings.EqualFold(current.ADKIM, val)
			case "aspf":
				changed = !strings.EqualFold(current.ASPF, val)
			case "fo":
				changed = !current.HasFO || !strings.EqualFold(current.FO, val)
			case "rua":
				changed = !uriListMatchesLive(val, current.RUA)
			case "ruf":
				changed = !uriListMatchesLive(val, current.RUF)
			}
		}

		parts = append(parts, RecordPart{
			Tag:     tag,
			Value:   val,
			Raw:     seg,
			Changed: changed,
		})
	}
	return parts
}

func hasValidRUAs(uris []dmarc.ParsedURI) bool {
	for _, u := range uris {
		if u.Valid && u.CleanURI != "" {
			return true
		}
	}
	return false
}

// CheckNeedsReportAddress reports whether chk represents a valid DMARC record without any usable rua URI.
func CheckNeedsReportAddress(chk store.CheckRecord) bool {
	if chk.DMARCStatus == "fail" || chk.DMARCStatus == "err" || chk.DMARCParsedJSON == "" || chk.DMARCParsedJSON == "null" {
		return false
	}
	var rec dmarc.Record
	if err := json.Unmarshal([]byte(chk.DMARCParsedJSON), &rec); err != nil || rec.Version != "DMARC1" {
		return false
	}
	return !hasValidRUAs(rec.RUA)
}

// DomainNeedsReportAddress reports whether dom is an unparked direct-policy domain
// whose valid live DMARC record lacks a usable rua address (including Fix records).
func DomainNeedsReportAddress(dom store.Domain, chk store.CheckRecord, hasChk bool) bool {
	if dom.IsParked || dom.ManagedByParent != "" || !hasChk {
		return false
	}
	switch dom.CurrentStage {
	case StageFixRecords, StageMonitor, StageQuarantine, StageReject:
	default:
		return false
	}
	return CheckNeedsReportAddress(chk)
}

// DisplayDMARCStatus computes the refined DMARC badge status ("ok", "mon", "norua", "warn",
// "rev", "fail", "off", "err") and whether a valid DMARC record is missing a usable rua URI.
// It works on both newly checked and previously stored checks without requiring a DB migration.
func DisplayDMARCStatus(chk store.CheckRecord, hasChk bool) (status string, missingRUA bool) {
	if !hasChk {
		return "off", false
	}
	switch chk.DMARCStatus {
	case "fail", "err", "off":
		return chk.DMARCStatus, false
	}
	if chk.DMARCParsedJSON != "" && chk.DMARCParsedJSON != "null" {
		var rec dmarc.Record
		if err := json.Unmarshal([]byte(chk.DMARCParsedJSON), &rec); err == nil && rec.Version == "DMARC1" {
			if !hasValidRUAs(rec.RUA) {
				return "norua", true
			}
			switch chk.DMARCStatus {
			case "ok":
				return "ok", false
			case "rev":
				return "rev", false
			case "warn":
				hasOtherWarn := false
				hasReview := false
				hasPNoneFinding := false
				for _, f := range chk.Findings {
					if f.Protocol != "dmarc" && f.Protocol != "rua" {
						continue
					}
					if f.Code == "dmarc_p_none" {
						hasPNoneFinding = true
						continue
					}
					if f.Code == "dmarc_no_rua" {
						continue
					}
					switch f.Level {
					case "warn":
						hasOtherWarn = true
					case "review":
						hasReview = true
					}
				}
				if hasOtherWarn {
					return "warn", false
				}
				if hasReview {
					return "rev", false
				}
				effP := rec.P
				if !rec.HasP {
					effP = "none"
				} else if chk.DMARCInherited && rec.HasSP && rec.SP != "" {
					effP = rec.SP
				}
				if hasPNoneFinding || effP == "none" {
					return "mon", false
				}
				return "warn", false
			}
		}
	}
	return chk.DMARCStatus, false
}

// ProtoStatusLabel maps a protocol badge status to its human-readable granular label
// used in UI tooltips, Domain headers, and Estate/Client exports.
func ProtoStatusLabel(status string, isDKIM bool, hasCheck bool) string {
	if !hasCheck {
		return "Not checked"
	}
	switch status {
	case "ok":
		return "Pass"
	case "mon":
		return "Monitor"
	case "norua":
		return "No RUA"
	case "warn":
		return "Warning"
	case "rev":
		return "Review"
	case "fail":
		return "Fail"
	case "off":
		if isDKIM {
			return "Not needed"
		}
		return "Not needed"
	default:
		return "Couldn't check"
	}
}

func uriListMatchesLive(val string, live []dmarc.ParsedURI) bool {
	var liveSet []string
	seenLive := make(map[string]struct{})
	for _, u := range live {
		if !u.Valid || u.HasObsoleteSize || u.CleanURI == "" {
			return false
		}
		low := strings.ToLower(u.CleanURI)
		if _, ok := seenLive[low]; !ok {
			seenLive[low] = struct{}{}
			liveSet = append(liveSet, low)
		}
	}
	var wantSet []string
	seenWant := make(map[string]struct{})
	for _, raw := range strings.Split(val, ",") {
		item := strings.ToLower(strings.TrimSpace(raw))
		if item == "" {
			continue
		}
		if _, ok := seenWant[item]; !ok {
			seenWant[item] = struct{}{}
			wantSet = append(wantSet, item)
		}
	}
	if len(liveSet) != len(wantSet) {
		return false
	}
	for _, w := range wantSet {
		if _, ok := seenLive[w]; !ok {
			return false
		}
	}
	return true
}

// BuildRollbackRecord produces the exact DMARC record to step back one stage
// (Reject -> Quarantine, Quarantine -> Monitor).
func BuildRollbackRecord(dom store.Domain, current dmarc.Record, isSubdomainOrg bool) (SuggestedRecord, bool) {
	if dom.ManagedByParent != "" {
		return SuggestedRecord{}, false
	}
	var prevStage string
	switch dom.CurrentStage {
	case StageReject:
		prevStage = StageQuarantine
	case StageQuarantine:
		prevStage = StageMonitor
	default:
		return SuggestedRecord{}, false
	}
	return BuildNextRecord(context.Background(), nil, dom, current, isSubdomainOrg, prevStage, nil), true
}

// GenuineSubdomains collects all distinct header_from subdomains of dom.FQDN seen in report rows
// belonging to senders classified as Genuine.
func GenuineSubdomains(ctx context.Context, st *store.Store, dom store.Domain) ([]string, error) {
	rows, err := st.ListReportRows(ctx, dom.ID)
	if err != nil {
		return nil, err
	}
	idents, err := st.ListSenderIdentities(ctx, dom.ID)
	if err != nil {
		return nil, err
	}
	decisions, err := st.ListSenderDecisions(ctx, dom.ID)
	if err != nil {
		return nil, err
	}
	identToSender := make(map[int64]int64, len(idents))
	for _, si := range idents {
		identToSender[si.ID] = si.SenderID
	}

	suffix := "." + strings.ToLower(dom.FQDN)
	seen := make(map[string]struct{})
	for _, row := range rows {
		sid, ok := identToSender[row.SenderIdentityID]
		if !ok {
			continue
		}
		dec, ok := decisions[sid]
		if !ok || dec.Classification != "genuine" {
			continue
		}
		hf := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(row.HeaderFrom), "."))
		if hf != "" && hf != dom.FQDN && strings.HasSuffix(hf, suffix) {
			seen[hf] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for sub := range seen {
		out = append(out, sub)
	}
	sort.Strings(out)
	return out, nil
}

// checkNPSubdomains queries DNS for every genuine subdomain before adding np=reject (Section 8).
// Only an explicit NXDOMAIN ("name does not exist") means non-existent; NODATA means the node exists.
// If any lookup fails, np=reject is omitted with an explicit reason.
func checkNPSubdomains(ctx context.Context, resolver dnsx.Resolver, apexFQDN string, subdomains []string) (bool, string) {
	if len(subdomains) == 0 {
		return true, ""
	}
	if resolver == nil {
		return false, "Left out np=reject because no DNS resolver was available to check genuine subdomains."
	}

	suffix := "." + strings.ToLower(apexFQDN)
	for _, sub := range subdomains {
		sub = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sub), "."))
		if sub == "" || sub == apexFQDN || !strings.HasSuffix(sub, suffix) {
			continue
		}
		// RFC 8020 / RFC 9989 Appendix A.4: querying TypeA distinguishes NXDOMAIN (name does not exist)
		// from NODATA/OK (name exists in DNS, even if only MX/TXT/empty-non-terminal records exist).
		qRes := resolver.QueryOwn(ctx, sub, dnsx.TypeA)
		switch qRes.Outcome {
		case dnsx.OutcomeNXDOMAIN:
			return false, fmt.Sprintf("Left out np=reject because genuine mail uses %s, which does not exist in DNS (NXDOMAIN).", sub)
		case dnsx.OutcomeTempError, dnsx.OutcomeStillUpdating:
			return false, fmt.Sprintf("Left out np=reject because the DNS check for genuine subdomain %s failed (%s).", sub, qRes.Detail)
		case dnsx.OutcomeOK, dnsx.OutcomeNODATA:
			// Subdomain exists in DNS, so np=reject will not affect it.
		}
	}
	return true, ""
}

// RecordsSemanticallyEqual checks whether a live DNS DMARC record means the same as an expected record (Section 8).
//   - Ignores tag order, spacing, and case where RFC 9989 allows (keeping v=DMARC1 case-sensitive).
//   - Accepts leftover historic rf, ri, or pct=100 with an informational Note.
//   - Rejects t=y (testing mode) and pct < 100.
func RecordsSemanticallyEqual(live, expected dmarc.Record) SemanticCompareResult {
	var res SemanticCompareResult

	if live.Version != "DMARC1" {
		res.Differences = append(res.Differences, "Live record does not start with valid v=DMARC1.")
		return res
	}
	if len(live.SyntaxErrors) > 0 {
		res.Differences = append(res.Differences, fmt.Sprintf("Live record has syntax errors: %s.", strings.Join(live.SyntaxErrors, "; ")))
	}

	// Never accept t=y or pct < 100 (Section 8).
	if live.T == "y" {
		res.Differences = append(res.Differences, "Live record has testing mode (t=y), which softens enforcement.")
	}
	if live.HasPct {
		if live.Pct == nil || *live.Pct < 100 {
			res.Differences = append(res.Differences, "Live record has pct below 100, so older receivers will not apply the full policy.")
		}
	}

	// Collect informational notes for accepted historic leftovers (rf, ri, pct=100, !size).
	var leftovers []string
	if live.HasPct && live.Pct != nil && *live.Pct == 100 {
		leftovers = append(leftovers, "pct=100")
	}
	if live.HasRF {
		leftovers = append(leftovers, "rf")
	}
	if live.HasRI {
		leftovers = append(leftovers, "ri")
	}
	if len(leftovers) > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("Accepted leftover historic tag(s) (%s); RFC 9989 receivers ignore them.", strings.Join(leftovers, ", ")))
	}

	hasSizeSuffix := false
	for _, u := range append(append([]dmarc.ParsedURI(nil), live.RUA...), live.RUF...) {
		if u.HasObsoleteSize {
			hasSizeSuffix = true
			break
		}
	}
	if hasSizeSuffix {
		res.Notes = append(res.Notes, "Accepted obsolete !size URI suffix in live record.")
	}

	// Policy p=.
	if !live.HasP || live.P != expected.P {
		liveP := live.P
		if !live.HasP {
			liveP = "(missing)"
		}
		res.Differences = append(res.Differences, fmt.Sprintf("Policy p is %s in live DNS, expected %s.", liveP, expected.P))
	}

	// Subdomain policy sp=.
	liveEffectiveSP := live.P
	if live.HasSP {
		liveEffectiveSP = live.SP
	}
	if expected.HasSP {
		if liveEffectiveSP != expected.SP {
			res.Differences = append(res.Differences, fmt.Sprintf("Subdomain policy sp is %s in live DNS, expected %s.", liveEffectiveSP, expected.SP))
		}
	} else if live.HasSP && live.SP != live.P {
		res.Differences = append(res.Differences, fmt.Sprintf("Live record sets sp=%s, which was not expected.", live.SP))
	}

	// Non-existent subdomain policy np=.
	if expected.HasNP {
		liveEffectiveNP := liveEffectiveSP
		if live.HasNP {
			liveEffectiveNP = live.NP
		}
		if liveEffectiveNP != expected.NP {
			res.Differences = append(res.Differences, fmt.Sprintf("Non-existent subdomain policy np is %s in live DNS, expected %s.", liveEffectiveNP, expected.NP))
		}
	} else if live.HasNP && live.NP != liveEffectiveSP {
		res.Differences = append(res.Differences, fmt.Sprintf("Live record sets np=%s, which was omitted from the suggested record.", live.NP))
	}

	// Alignment tags (default relaxed "r").
	if defaultStr(live.ADKIM, "r") != defaultStr(expected.ADKIM, "r") {
		res.Differences = append(res.Differences, fmt.Sprintf("adkim is %s in live DNS, expected %s.", defaultStr(live.ADKIM, "r"), defaultStr(expected.ADKIM, "r")))
	}
	if defaultStr(live.ASPF, "r") != defaultStr(expected.ASPF, "r") {
		res.Differences = append(res.Differences, fmt.Sprintf("aspf is %s in live DNS, expected %s.", defaultStr(live.ASPF, "r"), defaultStr(expected.ASPF, "r")))
	}

	// Reporting URIs (compare normalised clean URI sets, case-insensitive, order-independent).
	if !uriSetsEqual(live.RUA, expected.RUA) {
		res.Differences = append(res.Differences, "Aggregate report addresses (rua) differ from the suggested record.")
	}
	if !uriSetsEqual(live.RUF, expected.RUF) {
		res.Differences = append(res.Differences, "Failure report addresses (ruf) differ from the suggested record.")
	}
	if expected.HasFO || (live.HasFO && len(live.RUF) > 0) {
		if normaliseFO(live.FO) != normaliseFO(expected.FO) {
			res.Differences = append(res.Differences, fmt.Sprintf("fo is %s in live DNS, expected %s.", defaultStr(live.FO, "0"), defaultStr(expected.FO, "0")))
		}
	}

	res.Match = len(res.Differences) == 0
	return res
}

// SuggestNextRecord evaluates the 5-rule move-forward gate, enforces the none -> reject block,
// override reason, and low-volume acknowledgement, builds the next DMARC record, and saves the
// suggestion with its date, rule snapshot, override reason, and low-volume tick in SQLite (F3).
// ConfirmPublishedRecord can then verify live DNS against this saved suggestion on a later day
// without failing Rule 5.
func SuggestNextRecord(
	ctx context.Context,
	st *store.Store,
	resolver dnsx.Resolver,
	clk clock.Clock,
	dom store.Domain,
	current dmarc.Record,
	isSubdomainOrg bool,
	targetStage string,
	settings Settings,
	opts ConfirmOptions,
) (SuggestedRecord, GateEvaluation, error) {
	if clk == nil {
		clk = clock.RealClock{}
	}
	if dom.ManagedByParent != "" {
		return SuggestedRecord{}, GateEvaluation{}, fmt.Errorf("domain is managed by %s; make policy changes on the parent domain", dom.ManagedByParent)
	}

	var gate GateEvaluation
	if opts.IsRollback {
		if err := ValidateMoveRequest(dom, GateEvaluation{}, targetStage, opts); err != nil {
			return SuggestedRecord{}, GateEvaluation{}, err
		}
	} else {
		// H1: From Fix records, non-parked domains may only suggest p=none, or keep an existing valid stronger policy.
		// Parked domains keep their direct route to reject. Overrides cannot bypass this.
		if dom.CurrentStage == StageFixRecords {
			effectiveCurrent := current
			if st != nil && dom.LastGoodCheckID != nil {
				effectiveCurrent = lastGoodDMARCRecord(ctx, st, dom)
			}
			allowed := allowedFixRecordsStage(dom, effectiveCurrent)
			if targetStage != allowed {
				return SuggestedRecord{}, GateEvaluation{}, fmt.Errorf(
					"from Fix records, only %s (%s) is allowed for this domain; cannot suggest %s",
					StageLabel(allowed), PolicyForStage(allowed), StageLabel(targetStage),
				)
			}
		}
		// Always block direct none -> reject on non-parked domains (Section 8 & F3).
		if dom.CurrentStage == StageMonitor && targetStage == StageReject && !dom.IsParked {
			return SuggestedRecord{}, GateEvaluation{}, errors.New("cannot jump directly from Monitor (p=none) to Reject (p=reject); move to Quarantine first")
		}
		if dom.CurrentStage != StageFixRecords {
			if targetStage == dom.CurrentStage && !dom.IsParked && current.Version == "DMARC1" && !hasValidRUAs(current.RUA) {
				// K7: Valid DMARC with no usable rua may suggest adding a report address keeping the current policy,
				// without needing move-forward gate rules.
			} else {
				var err error
				gate, err = EvaluateGate(ctx, st, clk, dom, settings)
				if err != nil {
					return SuggestedRecord{}, GateEvaluation{}, err
				}
				if err := ValidateMoveRequest(dom, gate, targetStage, opts); err != nil {
					return SuggestedRecord{}, gate, err
				}
			}
		}
	}

	var genSubs []string
	if targetStage == StageReject && !opts.IsRollback && !dom.IsParked && st != nil {
		var err error
		genSubs, err = GenuineSubdomains(ctx, st, dom)
		if err != nil {
			return SuggestedRecord{}, gate, fmt.Errorf("load genuine subdomains: %w", err)
		}
	}

	sug := BuildNextRecordWithMailbox(ctx, resolver, dom, current, isSubdomainOrg, targetStage, genSubs, settings.DefaultReportMailbox())

	if st != nil {
		snapBytes, _ := json.Marshal(gate)
		ps := store.PendingSuggestion{
			DomainID:         dom.ID,
			FromStage:        dom.CurrentStage,
			TargetStage:      sug.TargetStage,
			Host:             sug.Host,
			RecordValue:      sug.Value,
			SuggestedAt:      clk.NowUTC(),
			GatePassed:       gate.AllPassed || dom.CurrentStage == StageFixRecords,
			GateSnapshotJSON: string(snapBytes),
			OverrideUsed:     opts.Override,
			OverrideReason:   strings.TrimSpace(opts.OverrideReason),
			LowVolumeAck:     opts.LowVolumeAck,
			IsRollback:       opts.IsRollback,
			RollbackReason:   strings.TrimSpace(opts.RollbackReason),
		}
		if err := st.SavePendingSuggestion(ctx, ps); err != nil {
			return SuggestedRecord{}, gate, fmt.Errorf("save pending suggestion: %w", err)
		}
	}
	return sug, gate, nil
}

// ConfirmPublishedRecord implements "I've published it, check DNS" (Section 8 & F3).
// When a pending suggestion was saved when the record was suggested, confirmation only compares
// live DNS against the saved suggestion (while always preserving the block on none -> reject).
func ConfirmPublishedRecord(
	ctx context.Context,
	st *store.Store,
	resolver dnsx.Resolver,
	clk clock.Clock,
	dom store.Domain,
	checkInput check.DomainInput,
	expected SuggestedRecord,
	settings Settings,
	opts ConfirmOptions,
) (ConfirmResult, error) {
	if clk == nil {
		clk = clock.RealClock{}
	}
	if dom.ManagedByParent != "" {
		return ConfirmResult{
			Confirmed:   false,
			Status:      "rejected",
			Domain:      dom,
			Differences: []string{fmt.Sprintf("Domain is managed by %s; publish changes on the parent domain.", dom.ManagedByParent)},
		}, nil
	}

	// H1: Enforce Fix records stage constraints unconditionally, even with an override.
	if !opts.IsRollback && dom.CurrentStage == StageFixRecords {
		allowed := allowedFixRecordsStage(dom, lastGoodDMARCRecord(ctx, st, dom))
		if expected.TargetStage != allowed {
			valErr := fmt.Errorf(
				"from Fix records, only %s (%s) is allowed for this domain; cannot confirm %s",
				StageLabel(allowed), PolicyForStage(allowed), StageLabel(expected.TargetStage),
			)
			return ConfirmResult{
				Confirmed:   false,
				Status:      "rejected",
				Domain:      dom,
				Differences: []string{valErr.Error()},
			}, valErr
		}
	}

	// F3: Always keep the block on jumping directly from none (monitor) to reject, except parked domains.
	if !opts.IsRollback && dom.CurrentStage == StageMonitor && expected.TargetStage == StageReject && !dom.IsParked {
		valErr := errors.New("cannot jump directly from Monitor (p=none) to Reject (p=reject); move to Quarantine first")
		return ConfirmResult{
			Confirmed:   false,
			Status:      "rejected",
			Domain:      dom,
			Differences: []string{valErr.Error()},
		}, valErr
	}

	// F3: Check whether a matching pending suggestion was already evaluated and saved when suggested.
	usedSavedSuggestion := false
	if st != nil {
		if saved, hasSaved, err := st.GetPendingSuggestion(ctx, dom.ID); err == nil && hasSaved {
			if saved.FromStage == dom.CurrentStage && saved.TargetStage == expected.TargetStage {
				// Enforce none -> reject block on saved suggestion too.
				if !saved.IsRollback && dom.CurrentStage == StageMonitor && saved.TargetStage == StageReject && !dom.IsParked {
					valErr := errors.New("cannot jump directly from Monitor (p=none) to Reject (p=reject); move to Quarantine first")
					return ConfirmResult{
						Confirmed:   false,
						Status:      "rejected",
						Domain:      dom,
						Differences: []string{valErr.Error()},
					}, valErr
				}
				if parsedSaved, ok := dmarc.ParseRecord(saved.RecordValue); ok {
					expected.Value = saved.RecordValue
					expected.Expected = parsedSaved
				}
				opts.Override = saved.OverrideUsed
				opts.OverrideReason = saved.OverrideReason
				opts.LowVolumeAck = saved.LowVolumeAck
				opts.IsRollback = saved.IsRollback
				if saved.RollbackReason != "" {
					opts.RollbackReason = saved.RollbackReason
				}
				usedSavedSuggestion = true
			}
		}
	}

	isAddReportAddress := false
	isFixRecordsReportAdd := false
	if !opts.IsRollback && !dom.IsParked && dom.ManagedByParent == "" && hasValidRUAs(expected.Expected.RUA) {
		prevNeedsRUA := false
		if st != nil && dom.LastGoodCheckID != nil {
			if prevChk, cerr := st.GetCheck(ctx, *dom.LastGoodCheckID); cerr == nil && CheckNeedsReportAddress(prevChk) {
				prevNeedsRUA = true
			}
		}
		if dom.CurrentStage == StageFixRecords && prevNeedsRUA {
			isAddReportAddress = true
			isFixRecordsReportAdd = true
		} else if dom.CurrentStage != StageFixRecords && expected.TargetStage == dom.CurrentStage &&
			(dom.CurrentStage == StageMonitor || dom.CurrentStage == StageQuarantine || dom.CurrentStage == StageReject) &&
			(usedSavedSuggestion || prevNeedsRUA) {
			isAddReportAddress = true
		}
	}

	if !usedSavedSuggestion && !isAddReportAddress {
		if !opts.IsRollback && dom.CurrentStage != StageFixRecords {
			gate, err := EvaluateGate(ctx, st, clk, dom, settings)
			if err != nil {
				return ConfirmResult{}, err
			}
			if valErr := ValidateMoveRequest(dom, gate, expected.TargetStage, opts); valErr != nil {
				return ConfirmResult{
					Confirmed:   false,
					Status:      "rejected",
					Domain:      dom,
					Differences: []string{valErr.Error()},
				}, valErr
			}
		} else if opts.IsRollback {
			if valErr := ValidateMoveRequest(dom, GateEvaluation{}, expected.TargetStage, opts); valErr != nil {
				return ConfirmResult{
					Confirmed:   false,
					Status:      "rejected",
					Domain:      dom,
					Differences: []string{valErr.Error()},
				}, valErr
			}
		}
	}

	checkInput.DomainID = dom.ID
	checkInput.FQDN = dom.FQDN
	checkInput.IsParked = dom.IsParked
	checkInput.M365Override = dom.M365Override

	out := check.CheckOne(ctx, resolver, clk, checkInput)
	savedCheck, err := st.SaveCheck(ctx, out.Record)
	if err != nil {
		return ConfirmResult{}, fmt.Errorf("save confirmation check: %w", err)
	}
	attemptID := savedCheck.ID
	dom.LastAttemptCheckID = &attemptID

	if out.OverallStatus == "couldnt_check" || out.OverallStatus == "still_updating" {
		_ = st.UpdateDomain(ctx, dom)
		return ConfirmResult{
			Confirmed:   false,
			Status:      out.OverallStatus,
			Domain:      dom,
			ExpectedRaw: expected.Value,
			ErrorDetail: out.ErrorDetail,
		}, nil
	}

	goodID := savedCheck.ID
	dom.LastGoodCheckID = &goodID

	if !isFixRecordsReportAdd && (out.Record.SPFStatus == "fail" || out.Record.SPFStatus == "err") {
		_ = st.UpdateDomain(ctx, dom)
		return ConfirmResult{
			Confirmed:   false,
			Status:      "mismatch",
			Domain:      dom,
			LiveRaw:     firstDMARCRaw(out),
			ExpectedRaw: expected.Value,
			Differences: []string{"SPF is failing in live DNS; fix SPF before confirming this stage."},
		}, nil
	}
	if !isFixRecordsReportAdd && !dom.IsParked && (out.Record.DKIMStatus == "fail" || out.Record.DKIMStatus == "err") {
		_ = st.UpdateDomain(ctx, dom)
		return ConfirmResult{
			Confirmed:   false,
			Status:      "mismatch",
			Domain:      dom,
			LiveRaw:     firstDMARCRaw(out),
			ExpectedRaw: expected.Value,
			Differences: []string{"DKIM is failing in live DNS; fix DKIM before confirming this stage."},
		}, nil
	}

	if out.DMARC.Parsed == nil || out.DMARC.Inherited {
		_ = st.UpdateDomain(ctx, dom)
		return ConfirmResult{
			Confirmed:   false,
			Status:      "mismatch",
			Domain:      dom,
			LiveRaw:     firstDMARCRaw(out),
			ExpectedRaw: expected.Value,
			Differences: []string{fmt.Sprintf("No direct DMARC TXT record found at _dmarc.%s.", dom.FQDN)},
		}, nil
	}

	cmp := RecordsSemanticallyEqual(*out.DMARC.Parsed, expected.Expected)
	if !cmp.Match {
		_ = st.UpdateDomain(ctx, dom)
		return ConfirmResult{
			Confirmed:   false,
			Status:      "mismatch",
			Domain:      dom,
			LiveRaw:     out.DMARC.Parsed.Raw,
			ExpectedRaw: expected.Value,
			Notes:       cmp.Notes,
			Differences: cmp.Differences,
		}, nil
	}

	// Confirmed live! Move stage (unless confirming rua while SPF/DKIM are still failing at Fix records),
	// record history, and schedule the next review.
	prevStage := dom.CurrentStage
	nowUTC := clk.NowUTC()
	nextStage := expected.TargetStage
	stillFixingAfterReportAdd := false
	if isFixRecordsReportAdd {
		derived := DeriveStageFromCheck(out, dom.IsParked)
		if derived != StageFixRecords {
			nextStage = derived
		} else {
			nextStage = prevStage
			stillFixingAfterReportAdd = true
		}
	}
	dom.CurrentStage = nextStage
	if !isAddReportAddress {
		dom.StageSince = &nowUTC
		dom.StageSinceSource = "dns"
	} else if !stillFixingAfterReportAdd && (dom.StageSince == nil || prevStage == StageFixRecords) {
		dom.StageSince = &nowUTC
		dom.StageSinceSource = "dns"
	}
	dom.RegressionFlagged = false
	dom.RegressionSummary = ""
	dom.ManagedByParent = ""

	if err := st.UpdateDomain(ctx, dom); err != nil {
		return ConfirmResult{}, fmt.Errorf("update confirmed domain: %w", err)
	}
	_ = st.DeletePendingSuggestion(ctx, dom.ID)

	eventType := "stage_confirmed"
	completionKind := "stage_confirmed"
	reason := ""
	summary := fmt.Sprintf("Confirmed live DNS move from %s to %s.", StageLabel(prevStage), StageLabel(nextStage))
	switch {
	case isAddReportAddress:
		eventType = "rua_added"
		completionKind = "rua_added"
		if prevStage != nextStage {
			summary = fmt.Sprintf("Confirmed published DMARC report address and moved from %s to %s.", StageLabel(prevStage), StageLabel(nextStage))
		} else {
			summary = fmt.Sprintf("Confirmed published DMARC report address at %s.", StageLabel(prevStage))
		}
	case opts.IsRollback:
		eventType = "rollback_confirmed"
		completionKind = "rollback"
		reason = strings.TrimSpace(opts.RollbackReason)
		summary = fmt.Sprintf("Confirmed rollback from %s to %s.", StageLabel(prevStage), StageLabel(nextStage))
	case opts.Override:
		eventType = "override_confirmed"
		completionKind = "override"
		reason = strings.TrimSpace(opts.OverrideReason)
		summary = fmt.Sprintf("Confirmed override move from %s to %s.", StageLabel(prevStage), StageLabel(nextStage))
	}

	_, err = st.AddStageHistory(ctx, store.StageHistoryEntry{
		DomainID:       dom.ID,
		OccurredAt:     nowUTC,
		EventType:      eventType,
		FromStage:      prevStage,
		ToStage:        nextStage,
		Summary:        summary,
		Reason:         reason,
		RecordSnapshot: out.DMARC.Parsed.Raw,
	})
	if err != nil {
		return ConfirmResult{}, fmt.Errorf("record stage history: %w", err)
	}

	if stillFixingAfterReportAdd {
		return ConfirmResult{
			Confirmed: true,
			Status:    "confirmed",
			Domain:    dom,
			LiveRaw:   out.DMARC.Parsed.Raw,
		}, nil
	}

	cadence := reviewCadenceForStage(dom, nextStage, settings)
	if isAddReportAddress {
		cadence = 1
	}
	rev, err := review.ScheduleNextReview(ctx, st, clk, dom.ID, cadence, completionKind, reason)
	if err != nil {
		return ConfirmResult{}, fmt.Errorf("schedule next review: %w", err)
	}

	return ConfirmResult{
		Confirmed:   true,
		Status:      "confirmed",
		Domain:      dom,
		Review:      &rev,
		LiveRaw:     out.DMARC.Parsed.Raw,
		ExpectedRaw: expected.Value,
		Notes:       cmp.Notes,
	}, nil
}

func allowedFixRecordsStage(dom store.Domain, current dmarc.Record) string {
	if dom.IsParked {
		return StageReject
	}
	if current.Version == "DMARC1" && current.HasP {
		switch current.P {
		case "quarantine":
			return StageQuarantine
		case "reject":
			return StageReject
		}
	}
	return StageMonitor
}

func lastGoodDMARCRecord(ctx context.Context, st *store.Store, dom store.Domain) dmarc.Record {
	if st == nil || dom.LastGoodCheckID == nil {
		return dmarc.Record{}
	}
	chk, err := st.GetCheck(ctx, *dom.LastGoodCheckID)
	if err != nil {
		return dmarc.Record{}
	}
	var parsed dmarc.Record
	if err := json.Unmarshal([]byte(chk.DMARCParsedJSON), &parsed); err != nil {
		return dmarc.Record{}
	}
	return parsed
}

// SuggestionNeedsRebuild reports whether a saved DMARC suggestion must be rebuilt because any
// carried-over part of the live DMARC record changed (rua, ruf, adkim, aspf, fo, or t).
// Returns false when live already matches expected semantically (J1).
func SuggestionNeedsRebuild(dom store.Domain, live, expected dmarc.Record, defaultMailbox string) bool {
	if live.Version != "DMARC1" {
		return false
	}
	if RecordsSemanticallyEqual(live, expected).Match {
		return false
	}

	liveRUA := make([]dmarc.ParsedURI, 0, len(live.RUA))
	for _, u := range live.RUA {
		if u.Valid && u.CleanURI != "" {
			liveRUA = append(liveRUA, u)
		}
	}
	if len(liveRUA) == 0 {
		mb := strings.ToLower(strings.TrimSpace(defaultMailbox))
		if mb == "" {
			mb = "quarantine"
		}
		addr := mb
		if !strings.Contains(mb, "@") {
			addr = mb + "@" + dom.FQDN
		}
		liveRUA = append(liveRUA, dmarc.ParsedURI{
			Raw:      "mailto:" + addr,
			Address:  addr,
			CleanURI: "mailto:" + addr,
			Valid:    true,
		})
	}
	if !uriSetsEqual(liveRUA, expected.RUA) {
		return true
	}
	if !uriSetsEqual(live.RUF, expected.RUF) {
		return true
	}
	if defaultStr(live.ADKIM, "r") != defaultStr(expected.ADKIM, "r") {
		return true
	}
	if defaultStr(live.ASPF, "r") != defaultStr(expected.ASPF, "r") {
		return true
	}
	liveFO := ""
	if live.HasFO {
		liveFO = strings.ToLower(strings.TrimSpace(live.FO))
	}
	expFO := ""
	if expected.HasFO {
		expFO = strings.ToLower(strings.TrimSpace(expected.FO))
	}
	if liveFO != expFO {
		return true
	}
	if defaultStr(live.T, "n") != defaultStr(expected.T, "n") {
		return true
	}
	return false
}

func defaultStr(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return strings.ToLower(strings.TrimSpace(val))
}

func uriSetsEqual(a, b []dmarc.ParsedURI) bool {
	setA := normaliseURISet(a)
	setB := normaliseURISet(b)
	if len(setA) != len(setB) {
		return false
	}
	for k := range setA {
		if !setB[k] {
			return false
		}
	}
	return true
}

func normaliseURISet(uris []dmarc.ParsedURI) map[string]bool {
	out := make(map[string]bool)
	for _, u := range uris {
		if !u.Valid || u.CleanURI == "" {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(u.CleanURI))] = true
	}
	return out
}

func normaliseFO(fo string) string {
	fo = strings.ToLower(strings.TrimSpace(fo))
	if fo == "" {
		return "0"
	}
	parts := strings.Split(fo, ":")
	seen := make(map[string]bool)
	var clean []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			clean = append(clean, p)
		}
	}
	if len(clean) == 0 {
		return "0"
	}
	sort.Strings(clean)
	return strings.Join(clean, ":")
}
