package stage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/dmarc"
	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/sender"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// EvaluateGate checks all 5 move-forward rules (plus B2 forwarded exemptions, B3 quiet-sender
// 30-day fallback and verdict notes, B6 >=12h day coverage, B7 inherited subdomain exclusion,
// C7 user-local-date Rule 5, parked fast-path, and low-volume warning).
func EvaluateGate(
	ctx context.Context,
	st *store.Store,
	clk clock.Clock,
	dom store.Domain,
	settings Settings,
) (GateEvaluation, error) {
	if clk == nil {
		clk = clock.RealClock{}
	}
	if settings.ReportWindowDays <= 0 {
		settings.ReportWindowDays = 30
	}
	if settings.PassRateReportDays <= 0 {
		settings.PassRateReportDays = 14
	}

	eval := GateEvaluation{
		CurrentStage:    dom.CurrentStage,
		ManagedByParent: dom.ManagedByParent,
	}

	// B7: Inherited subdomains never get a next record, move-forward gate, or review.
	if dom.ManagedByParent != "" {
		eval.Applicable = false
		eval.NotApplicableReason = fmt.Sprintf("Managed by %s — policy changes belong on the parent domain.", dom.ManagedByParent)
		return eval, nil
	}

	nextStage, ok := NextStageFor(dom)
	if !ok {
		eval.Applicable = false
		if dom.CurrentStage == StageFixRecords {
			eval.NotApplicableReason = "Fix failing DNS records before moving stages."
		} else {
			eval.NotApplicableReason = fmt.Sprintf("Domain is already at its target policy (%s).", StageLabel(dom.TargetPolicy))
		}
		return eval, nil
	}

	eval.Applicable = true
	eval.NextStage = nextStage

	// Parked domains send no email and skip straight to p=reject once live DNS passes today.
	if dom.IsParked {
		eval.ParkedFastPath = true
		r5 := evaluateRule5(ctx, st, clk, dom)
		eval.Rules = []GateRule{r5}
		eval.AllPassed = r5.Passed
		eval.CanMoveForward = r5.Passed
		return eval, nil
	}

	reports, err := st.ListReports(ctx, dom.ID)
	if err != nil {
		return eval, fmt.Errorf("list reports: %w", err)
	}
	rows, err := st.ListReportRows(ctx, dom.ID)
	if err != nil {
		return eval, fmt.Errorf("list report rows: %w", err)
	}
	senders, err := st.ListSenders(ctx, dom.ID)
	if err != nil {
		return eval, fmt.Errorf("list senders: %w", err)
	}
	idents, err := st.ListSenderIdentities(ctx, dom.ID)
	if err != nil {
		return eval, fmt.Errorf("list sender identities: %w", err)
	}
	decisions, err := st.ListSenderDecisions(ctx, dom.ID)
	if err != nil {
		return eval, fmt.Errorf("list sender decisions: %w", err)
	}

	coveredAll, window30 := buildWindow30(clk.NowUTC(), settings.ReportWindowDays, reports, rows)

	// Rule 1: At least StageDays days at current stage (respecting backdating, never crossing rollback/regression per F4).
	stageSince := clk.NowUTC()
	if dom.StageSince != nil {
		stageSince = *dom.StageSince
	}
	resetFloor := latestResetBoundary(ctx, st, dom.ID)
	backdated, _ := ComputeStageSinceWithFloor(reports, dom.CurrentStage, stageSince, settings.MaxBackdateGapDays, resetFloor)
	if backdated.Before(stageSince) && (resetFloor.IsZero() || !backdated.Before(resetFloor)) {
		stageSince = backdated
	}
	if !resetFloor.IsZero() && stageSince.Before(resetFloor) {
		stageSince = resetFloor
	}
	daysAtStage := int(clk.NowUTC().Sub(stageSince) / (24 * time.Hour))
	if daysAtStage < 0 {
		daysAtStage = 0
	}
	eval.DaysAtStage = daysAtStage
	r1Passed := daysAtStage >= settings.StageDays
	r1 := GateRule{
		Number:  1,
		Title:   fmt.Sprintf("At least %d days at %s", settings.StageDays, StageLabel(dom.CurrentStage)),
		Passed:  r1Passed,
		Summary: fmt.Sprintf("%d of %d days completed.", daysAtStage, settings.StageDays),
	}
	if !r1Passed {
		r1.ActionHint = fmt.Sprintf("Wait %d more day(s) or import earlier reports to backdate the stage clock.", settings.StageDays-daysAtStage)
	}

	// Rule 2: Reports cover at least ReportDaysNeeded of the last 30 UTC days (B6).
	coveredIn30 := 0
	for day := range window30 {
		if coveredAll[day] {
			coveredIn30++
		}
	}
	eval.CoveredDaysIn30 = coveredIn30
	r2Passed := coveredIn30 >= settings.ReportDaysNeeded
	r2 := GateRule{
		Number:  2,
		Title:   fmt.Sprintf("Reports cover at least %d of the last %d days", settings.ReportDaysNeeded, settings.ReportWindowDays),
		Passed:  r2Passed,
		Summary: fmt.Sprintf("%d of %d days covered (UTC).", coveredIn30, settings.ReportWindowDays),
	}
	if !r2Passed {
		r2.ActionHint = "Upload more DMARC aggregate reports to cover the missing days."
	}

	// Map sender_identity_id -> sender_id and sender_id -> Sender.
	identToSender, senderByID := buildSenderMaps(senders, idents)

	// Rule 3: Every non-exempt sender seen in the last 30 UTC days is marked (B2 forwarded exemption).
	unclassified, rowsBySenderIn30 := unclassifiedSendersIn30(window30, rows, identToSender, senderByID, decisions)
	eval.UnclassifiedSenders = unclassified

	r3Waiting := len(rowsBySenderIn30) == 0

	r3Passed := !r3Waiting && len(unclassified) == 0
	r3 := GateRule{
		Number:  3,
		Title:   "Every sender seen in the last 30 days is marked",
		Passed:  r3Passed,
		Waiting: r3Waiting,
	}
	switch {
	case r3Waiting:
		r3.Summary = "Waiting for reports to show senders seen in the last 30 days."
		r3.ActionHint = "Upload DMARC aggregate reports so sending sources can be checked and marked."
	case r3Passed:
		r3.Summary = "All active sending sources are marked."
	default:
		r3.Summary = fmt.Sprintf("%d sender(s) still unmarked: %s.", len(unclassified), strings.Join(unclassified, ", "))
		r3.ActionHint = "Mark each sender as Genuine or Not ours on the Reports screen."
	}

	// Build the last 14 distinct UTC days that have reports (for Rule 4).
	reportDaySet := make(map[string]bool)
	for _, row := range rows {
		if row.UTCDay != "" {
			reportDaySet[row.UTCDay] = true
		}
	}
	var allReportDays []string
	for d := range reportDaySet {
		allReportDays = append(allReportDays, d)
	}
	sort.Slice(allReportDays, func(i, j int) bool { return allReportDays[i] > allReportDays[j] })
	last14ReportDays := make(map[string]bool, settings.PassRateReportDays)
	for i := 0; i < len(allReportDays) && i < settings.PassRateReportDays; i++ {
		last14ReportDays[allReportDays[i]] = true
	}

	// Group all rows by sender_id (including subdomain header_from traffic per Section 8).
	allRowsBySender := make(map[int64][]store.ReportRow)
	for _, row := range rows {
		sid, ok := identToSender[row.SenderIdentityID]
		if !ok {
			continue
		}
		allRowsBySender[sid] = append(allRowsBySender[sid], row)
	}

	// Rule 4 (with F2 combined pass-rate across matching + not-matching rows of the same Genuine sender,
	// B3 30-day fallback and "Not seen since DD Mon", plus aligned DKIM requirement before Reject).
	// Also compute GenuineMessages30d for low-volume guard and F2 SiblingNotices.
	senderGroupKeys := make(map[int64]string, len(senders))
	for _, si := range idents {
		if _, set := senderGroupKeys[si.SenderID]; !set {
			if gk := sender.BaseGroupKey(si.IdentityKey); gk != "" {
				senderGroupKeys[si.SenderID] = gk
			}
		}
	}

	type genuineEvalGroup struct {
		primarySenderID int64
		displayName     string
		hasMatchingRow  bool
		rows            []store.ReportRow
	}
	groupByKey := make(map[string]*genuineEvalGroup)
	var groups []*genuineEvalGroup

	var genuineIDs []int64
	for sid, dec := range decisions {
		if dec.Classification == "genuine" {
			genuineIDs = append(genuineIDs, sid)
		}
	}
	sort.Slice(genuineIDs, func(i, j int) bool {
		si, sj := senderByID[genuineIDs[i]], senderByID[genuineIDs[j]]
		// Put matching rows before non-matching rows so the combined group inherits the clean service name.
		if si.IsMatching != sj.IsMatching {
			return si.IsMatching
		}
		if si.DisplayName != sj.DisplayName {
			return si.DisplayName < sj.DisplayName
		}
		return si.ID < sj.ID
	})

	for _, sid := range genuineIDs {
		snd := senderByID[sid]
		sRows := allRowsBySender[sid]
		gk := senderGroupKeys[sid]
		if gk != "" {
			if existing, ok := groupByKey[gk]; ok {
				existing.rows = append(existing.rows, sRows...)
				if snd.IsMatching && !existing.hasMatchingRow {
					existing.primarySenderID = snd.ID
					existing.displayName = snd.DisplayName
					existing.hasMatchingRow = true
				}
				continue
			}
		}
		grp := &genuineEvalGroup{
			primarySenderID: snd.ID,
			displayName:     snd.DisplayName,
			hasMatchingRow:  snd.IsMatching,
			rows:            append([]store.ReportRow(nil), sRows...),
		}
		groups = append(groups, grp)
		if gk != "" {
			groupByKey[gk] = grp
		}
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].displayName != groups[j].displayName {
			return groups[i].displayName < groups[j].displayName
		}
		return groups[i].primarySenderID < groups[j].primarySenderID
	})

	// F2 bullet 3: When only the matching row of a sender is marked Genuine, compute how many
	// emails from the same sender did not match on the sibling non-matching row.
	genuineMatchingByGroup := make(map[string]store.Sender)
	for _, sid := range genuineIDs {
		snd := senderByID[sid]
		if snd.IsMatching && !snd.IsForwardedGroup {
			if gk := senderGroupKeys[sid]; gk != "" {
				genuineMatchingByGroup[gk] = snd
			}
		}
	}
	for _, snd := range senders {
		if snd.IsMatching || snd.IsForwardedGroup {
			continue
		}
		if dec, ok := decisions[snd.ID]; ok && dec.Classification == "genuine" {
			continue
		}
		gk := senderGroupKeys[snd.ID]
		if gk == "" {
			continue
		}
		matchSnd, hasMatchGenuine := genuineMatchingByGroup[gk]
		if !hasMatchGenuine {
			continue
		}
		var unmatched30 int64
		for _, row := range rowsBySenderIn30[snd.ID] {
			unmatched30 += row.MsgCount
		}
		if unmatched30 > 0 {
			msg := fmt.Sprintf("%d email(s) from %s did not match.", unmatched30, matchSnd.DisplayName)
			if gk == "provider:m365" || strings.HasPrefix(matchSnd.DisplayName, "Microsoft 365") {
				msg += " These may be from another Microsoft 365 customer."
			}
			eval.SiblingNotices = append(eval.SiblingNotices, SiblingUnmatchedNotice{
				UnmatchedSenderID:   snd.ID,
				UnmatchedSenderName: snd.DisplayName,
				MatchingSenderID:    matchSnd.ID,
				MatchingSenderName:  matchSnd.DisplayName,
				UnmatchedMessages:   unmatched30,
				Message:             msg,
			})
		}
	}
	sort.Slice(eval.SiblingNotices, func(i, j int) bool {
		return eval.SiblingNotices[i].MatchingSenderName < eval.SiblingNotices[j].MatchingSenderName
	})

	thresholdBps := int64(math.Round(settings.PassRatePct * 100)) // e.g. 98.0 -> 9800

	for _, grp := range groups {
		var total14, pass14, dkim14 int64
		var total30, pass30, dkim30 int64
		var lastSeenDay string

		for _, row := range grp.rows {
			if row.UTCDay > lastSeenDay {
				lastSeenDay = row.UTCDay
			}
			if last14ReportDays[row.UTCDay] {
				total14 += row.MsgCount
				if row.DMARCPass {
					pass14 += row.MsgCount
				}
				if row.EvalDKIM == "pass" {
					dkim14 += row.MsgCount
				}
			}
			if window30[row.UTCDay] {
				total30 += row.MsgCount
				if row.DMARCPass {
					pass30 += row.MsgCount
				}
				if row.EvalDKIM == "pass" {
					dkim30 += row.MsgCount
				}
			}
		}

		eval.GenuineMessages30d += total30

		var evalTotal, evalPass, evalDKIM int64
		var windowLabel string

		switch {
		case total14 > 0:
			evalTotal, evalPass, evalDKIM = total14, pass14, dkim14
			windowLabel = fmt.Sprintf("last %d report days", settings.PassRateReportDays)
		case total30 > 0:
			// B3 fallback: 0 emails in last 14 report days -> judge on last 30 days instead.
			evalTotal, evalPass, evalDKIM = total30, pass30, dkim30
			windowLabel = fmt.Sprintf("last %d days", settings.ReportWindowDays)
		default:
			// B3 quiet sender: 0 emails in last 30 days too -> do NOT block, emit verdict note.
			eval.QuietSenderNotes = append(eval.QuietSenderNotes, formatQuietSenderNote(grp.displayName, lastSeenDay))
			continue
		}

		dmarcPct := float64(evalPass) * 100.0 / float64(evalTotal)
		dkimPct := float64(evalDKIM) * 100.0 / float64(evalTotal)

		if evalPass*10000 < thresholdBps*evalTotal {
			eval.FailingGenuineSenders = append(eval.FailingGenuineSenders, SenderGateStatus{
				SenderID:       grp.primarySenderID,
				DisplayName:    grp.displayName,
				WindowUsed:     windowLabel,
				TotalMessages:  evalTotal,
				DMARCPassCount: evalPass,
				DMARCPassPct:   dmarcPct,
				DKIMPassCount:  evalDKIM,
				DKIMPassPct:    dkimPct,
				Reason:         fmt.Sprintf("%s passed DMARC on %.1f%% of mail over the %s (needs %.1f%%).", grp.displayName, dmarcPct, windowLabel, settings.PassRatePct),
			})
			continue
		}

		// Section 8 & F2: Before suggesting reject, every active genuine sender must pass aligned DKIM
		// (calculated across matching + not-matching Genuine rows together, not SPF alone).
		if nextStage == StageReject && evalDKIM*10000 < thresholdBps*evalTotal {
			eval.DKIMBlockedSenders = append(eval.DKIMBlockedSenders, SenderGateStatus{
				SenderID:       grp.primarySenderID,
				DisplayName:    grp.displayName,
				WindowUsed:     windowLabel,
				TotalMessages:  evalTotal,
				DMARCPassCount: evalPass,
				DMARCPassPct:   dmarcPct,
				DKIMPassCount:  evalDKIM,
				DKIMPassPct:    dkimPct,
				Reason:         fmt.Sprintf("%s passed aligned DKIM on only %.1f%% of mail over the %s (needs %.1f%% before Reject).", grp.displayName, dkimPct, windowLabel, settings.PassRatePct),
			})
		}
	}

	r4Waiting := len(groups) == 0
	r4Passed := !r4Waiting && len(eval.FailingGenuineSenders) == 0 && len(eval.DKIMBlockedSenders) == 0
	r4 := GateRule{
		Number:  4,
		Title:   fmt.Sprintf("Each genuine sender passed DMARC on at least %.1f%%", settings.PassRatePct),
		Passed:  r4Passed,
		Waiting: r4Waiting,
	}
	switch {
	case r4Waiting:
		r4.Summary = "Waiting for at least one sender to be marked Genuine."
		r4.ActionHint = "Mark at least one genuine sender below so DMARC pass rates can be checked."
	case r4Passed && nextStage == StageReject:
		r4.Summary = "Every active genuine sender meets the DMARC and aligned DKIM pass rate."
	case r4Passed:
		r4.Summary = "Every active genuine sender meets the DMARC pass rate."
	case len(eval.FailingGenuineSenders) > 0:
		r4.Summary = eval.FailingGenuineSenders[0].Reason
		r4.ActionHint = "Fix SPF and DKIM for failing genuine senders before tightening policy."
	default:
		r4.Summary = eval.DKIMBlockedSenders[0].Reason
		r4.ActionHint = "Turn on matching DKIM signing for each genuine sender before moving to Reject."
	}

	// Rule 5: SPF, DKIM and DMARC pass on a check made today (user's local date, C7), and reports are authorised.
	r5 := evaluateRule5(ctx, st, clk, dom)

	eval.Rules = []GateRule{r1, r2, r3, r4, r5}
	eval.AllPassed = r1.Passed && r2.Passed && r3.Passed && r4.Passed && r5.Passed
	eval.CanMoveForward = eval.AllPassed

	// Low-volume guard (warns + asks for checkbox once reports exist, never blocks).
	if len(reports) > 0 && eval.GenuineMessages30d < settings.LowVolumeMin {
		eval.LowVolumeWarning = true
		eval.LowVolumeMessage = fmt.Sprintf(
			"Only %d genuine emails were seen in the last %d days (fewer than %d). Confirm you want to move on with limited data.",
			eval.GenuineMessages30d, settings.ReportWindowDays, settings.LowVolumeMin,
		)
	}

	return eval, nil
}

func isExemptForwardedRows(rows []store.ReportRow, decisions map[int64]store.SenderDecision) bool {
	if len(rows) == 0 {
		return false
	}
	for _, r := range rows {
		if !r.IsForwarded || r.ForwardedViaSenderID == nil {
			return false
		}
		dec, ok := decisions[*r.ForwardedViaSenderID]
		if !ok || dec.Classification != "genuine" {
			return false
		}
	}
	return true
}

func formatQuietSenderNote(displayName, lastSeenUTCDay string) string {
	if lastSeenUTCDay == "" {
		return fmt.Sprintf("%s: Not seen in stored reports", displayName)
	}
	t, err := time.Parse("2006-01-02", lastSeenUTCDay)
	if err != nil {
		return fmt.Sprintf("%s: Not seen since %s", displayName, lastSeenUTCDay)
	}
	return fmt.Sprintf("%s: Not seen since %s", displayName, t.Format("2 Jan"))
}

func evaluateRule5(ctx context.Context, st *store.Store, clk clock.Clock, dom store.Domain) GateRule {
	rule := GateRule{
		Number: 5,
		Title:  "SPF, DKIM and DMARC pass on a check made today, and reports are authorised",
	}
	if dom.LastGoodCheckID == nil {
		rule.Passed = false
		rule.Summary = "No completed DNS check has been saved for this domain yet."
		rule.ActionHint = "Run Check now on this domain."
		return rule
	}
	chk, err := st.GetCheck(ctx, *dom.LastGoodCheckID)
	if err != nil {
		rule.Passed = false
		rule.Summary = "Could not load the latest DNS check."
		rule.ActionHint = "Run Check now on this domain."
		return rule
	}

	// C7: "Today" means the user's local calendar date.
	nowLocal := clk.NowLocal()
	todayLocal := nowLocal.Format("2006-01-02")
	checkLocal := chk.CheckedAt.In(nowLocal.Location()).Format("2006-01-02")
	if checkLocal != todayLocal {
		rule.Passed = false
		checkLabel := chk.CheckedAt.In(nowLocal.Location()).Format("2 Jan 2006")
		todayLabel := nowLocal.Format("2 Jan 2006")
		rule.Summary = fmt.Sprintf("Latest DNS check was on %s (needs a check today, %s).", checkLabel, todayLabel)
		rule.ActionHint = "Run Check now before publishing the next record."
		return rule
	}

	return evaluateRule5DNSAndAuth(dom, chk, rule)
}

func evaluateRule5DNSAndAuth(dom store.Domain, chk store.CheckRecord, rule GateRule) GateRule {
	if chk.OverallStatus != "pass" && chk.OverallStatus != "pass_with_notes" {
		rule.Passed = false
		rule.Summary = "Today's DNS check did not pass."
		rule.ActionHint = "Fix the failing DNS records and run Check now."
		return rule
	}
	if chk.SPFStatus == "fail" || chk.SPFStatus == "err" {
		rule.Passed = false
		rule.Summary = "SPF failed on today's DNS check."
		rule.ActionHint = "Fix SPF and recheck."
		return rule
	}
	if !dom.IsParked && (chk.DKIMStatus == "fail" || chk.DKIMStatus == "err") {
		rule.Passed = false
		rule.Summary = "DKIM failed on today's DNS check."
		rule.ActionHint = "Fix DKIM and recheck."
		return rule
	}
	if chk.DMARCStatus == "fail" || chk.DMARCStatus == "err" {
		rule.Passed = false
		rule.Summary = "DMARC failed on today's DNS check."
		rule.ActionHint = "Fix DMARC and recheck."
		return rule
	}

	// F6: Incomplete SPF include lookups or failed RUA DNS lookups may never pass Rule 5.
	for _, f := range chk.Findings {
		switch f.Code {
		case "spf_include_lookup_failed":
			rule.Passed = false
			rule.Summary = f.Message
			rule.ActionHint = "Recheck once the SPF include responds so the full lookup count can be verified."
			return rule
		case "rua_lookup_error":
			rule.Passed = false
			rule.Summary = f.Message
			rule.ActionHint = "Recheck once the report domain responds so report authorisation can be verified."
			return rule
		}
	}

	// Check report destination authorisation (for non-parked domains, or whenever rua exists).
	var ruaChecks []dmarc.RUACheck
	_ = json.Unmarshal([]byte(chk.RUAChecksJSON), &ruaChecks)
	if !dom.IsParked {
		if len(ruaChecks) == 0 {
			rule.Passed = false
			rule.Summary = "No valid DMARC report (rua) destination is configured."
			rule.ActionHint = "Add a valid rua=mailto:... address so reports keep arriving."
			return rule
		}
		for _, rc := range ruaChecks {
			if rc.Status != "ok" {
				rule.Passed = false
				if rc.Status == "review" {
					rule.Summary = fmt.Sprintf("Confirm that reports should go to %s.", rc.Address)
					rule.ActionHint = "Open the Domain screen to confirm whether this mailbox belongs to this domain or client."
				} else {
					rule.Summary = fmt.Sprintf("Report destination %s is not ready (%s).", rc.Address, rc.Status)
					rule.ActionHint = "Authorise or confirm every DMARC report destination before moving on."
				}
				return rule
			}
		}
	}

	rule.Passed = true
	rule.Summary = "Live DNS passed today and report destinations are authorised."
	return rule
}

// EvaluateSavedSuggestionEligibility reports whether a previously saved forward suggestion may still
// be displayed as the active next step (J1): every rule must still pass except the "check made today"
// part of Rule 5. An overridden suggestion remains active.
func EvaluateSavedSuggestionEligibility(ctx context.Context, st *store.Store, dom store.Domain, gate GateEvaluation, overrideUsed, lowVolumeAck bool) bool {
	if overrideUsed {
		return true
	}
	if !gate.Applicable || dom.LastGoodCheckID == nil || st == nil {
		return false
	}
	chk, err := st.GetCheck(ctx, *dom.LastGoodCheckID)
	if err != nil {
		return false
	}
	if !evaluateRule5DNSAndAuth(dom, chk, GateRule{Number: 5}).Passed {
		return false
	}
	if dom.IsParked {
		return true
	}
	if len(gate.Rules) < 4 {
		return false
	}
	for i := 0; i < 4; i++ {
		if !gate.Rules[i].Passed {
			return false
		}
	}
	if gate.LowVolumeWarning && !lowVolumeAck {
		return false
	}
	return true
}

// ValidateMoveRequest checks whether a move from dom.CurrentStage to targetStage is permitted
// under the evaluated gate, override rules, low-volume acknowledgement, and the none -> reject prohibition.
func ValidateMoveRequest(dom store.Domain, gate GateEvaluation, targetStage string, opts ConfirmOptions) error {
	if dom.ManagedByParent != "" {
		return fmt.Errorf("cannot change policy on %s: managed by %s", dom.FQDN, dom.ManagedByParent)
	}
	if opts.IsRollback {
		if StageRank(targetStage) != StageRank(dom.CurrentStage)-1 || StageRank(targetStage) < StageRank(StageMonitor) {
			return fmt.Errorf("rollback from %s to %s is not valid", StageLabel(dom.CurrentStage), StageLabel(targetStage))
		}
		return nil
	}

	// Section 8 & C8: App NEVER suggests or allows moving directly from none (monitor) to reject, except parked domains.
	if dom.CurrentStage == StageMonitor && targetStage == StageReject && !dom.IsParked {
		return errors.New("cannot jump directly from Monitor (p=none) to Reject (p=reject); move to Quarantine first")
	}

	if !gate.Applicable {
		return errors.New(gate.NotApplicableReason)
	}
	if targetStage != gate.NextStage {
		return fmt.Errorf("next stage must be %s, not %s", StageLabel(gate.NextStage), StageLabel(targetStage))
	}
	if !gate.AllPassed {
		if !opts.Override || strings.TrimSpace(opts.OverrideReason) == "" {
			return errors.New("not all move-forward rules passed; provide an override reason to continue")
		}
	}
	if gate.LowVolumeWarning && !dom.IsParked && !opts.LowVolumeAck {
		return errors.New("low-volume confirmation checkbox must be ticked before moving forward")
	}
	return nil
}

// HasUnmarkedSendersInWindow checks whether domainID has any non-exempt unmarked senders in the
// last ReportWindowDays UTC window using the same Rule 3 & B2 forwarded exemption as EvaluateGate.
func HasUnmarkedSendersInWindow(
	ctx context.Context,
	st *store.Store,
	clk clock.Clock,
	domainID int64,
	settings Settings,
) bool {
	if clk == nil {
		clk = clock.RealClock{}
	}
	if settings.ReportWindowDays <= 0 {
		settings.ReportWindowDays = 30
	}
	reports, err := st.ListReports(ctx, domainID)
	if err != nil {
		return false
	}
	rows, err := st.ListReportRows(ctx, domainID)
	if err != nil {
		return false
	}
	senders, err := st.ListSenders(ctx, domainID)
	if err != nil {
		return false
	}
	idents, err := st.ListSenderIdentities(ctx, domainID)
	if err != nil {
		return false
	}
	decisions, err := st.ListSenderDecisions(ctx, domainID)
	if err != nil {
		return false
	}
	_, window30 := buildWindow30(clk.NowUTC(), settings.ReportWindowDays, reports, rows)
	identToSender, senderByID := buildSenderMaps(senders, idents)
	unclassified, rowsBySenderIn30 := unclassifiedSendersIn30(window30, rows, identToSender, senderByID, decisions)
	return len(rowsBySenderIn30) > 0 && len(unclassified) > 0
}

func buildWindow30(nowUTC time.Time, windowDays int, reports []store.Report, rows []store.ReportRow) (map[string]bool, map[string]bool) {
	if windowDays <= 0 {
		windowDays = 30
	}
	coveredAll := make(map[string]bool)
	for _, rep := range reports {
		for _, day := range report.CoveredUTCDays(rep.BeginTS, rep.EndTS) {
			coveredAll[day] = true
		}
	}
	todayUTC := truncateUTCDay(nowUTC)
	todayKey := todayUTC.Format("2006-01-02")
	hasTodayData := coveredAll[todayKey]
	if !hasTodayData {
		for _, row := range rows {
			if row.UTCDay == todayKey {
				hasTodayData = true
				break
			}
		}
	}
	windowEnd := todayUTC.AddDate(0, 0, -1)
	if hasTodayData {
		windowEnd = todayUTC
	}
	window30 := make(map[string]bool, windowDays)
	for i := 0; i < windowDays; i++ {
		window30[windowEnd.AddDate(0, 0, -i).Format("2006-01-02")] = true
	}
	return coveredAll, window30
}

func buildSenderMaps(senders []store.Sender, idents []store.SenderIdentity) (map[int64]int64, map[int64]store.Sender) {
	identToSender := make(map[int64]int64, len(idents))
	for _, si := range idents {
		identToSender[si.ID] = si.SenderID
	}
	senderByID := make(map[int64]store.Sender, len(senders))
	for _, s := range senders {
		senderByID[s.ID] = s
	}
	return identToSender, senderByID
}

func unclassifiedSendersIn30(
	window30 map[string]bool,
	rows []store.ReportRow,
	identToSender map[int64]int64,
	senderByID map[int64]store.Sender,
	decisions map[int64]store.SenderDecision,
) ([]string, map[int64][]store.ReportRow) {
	rowsBySenderIn30 := make(map[int64][]store.ReportRow)
	for _, row := range rows {
		if !window30[row.UTCDay] {
			continue
		}
		sid, ok := identToSender[row.SenderIdentityID]
		if !ok {
			continue
		}
		rowsBySenderIn30[sid] = append(rowsBySenderIn30[sid], row)
	}
	var unclassified []string
	for sid, sRows := range rowsBySenderIn30 {
		if _, decided := decisions[sid]; decided {
			continue
		}
		if isExemptForwardedRows(sRows, decisions) {
			continue
		}
		name := fmt.Sprintf("Sender #%d", sid)
		if s, ok := senderByID[sid]; ok && s.DisplayName != "" {
			name = s.DisplayName
		}
		unclassified = append(unclassified, name)
	}
	sort.Strings(unclassified)
	return unclassified, rowsBySenderIn30
}
