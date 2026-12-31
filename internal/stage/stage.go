package stage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/check"
	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/dmarc"
	"github.com/nova-jb-dev/RecordReport/internal/report"
	"github.com/nova-jb-dev/RecordReport/internal/review"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// DeriveStageFromCheck computes a domain's stage strictly from a definitive live DNS check outcome.
// Callers must never pass couldnt_check or still_updating outcomes here.
func DeriveStageFromCheck(out check.Outcome, isParked bool) string {
	spfFail := out.Record.SPFStatus == "fail" || out.Record.SPFStatus == "err"
	dkimFail := !isParked && (out.Record.DKIMStatus == "fail" || out.Record.DKIMStatus == "err")
	dmarcFail := out.Record.DMARCStatus == "fail" || out.Record.DMARCStatus == "err"

	if spfFail || dkimFail || dmarcFail || out.DMARC.Parsed == nil {
		return StageFixRecords
	}

	switch out.DMARC.EffectivePolicy {
	case "reject":
		return StageReject
	case "quarantine":
		return StageQuarantine
	case "none":
		if !isParked && !hasValidRUAs(out.DMARC.Parsed.RUA) {
			return StageFixRecords
		}
		return StageMonitor
	default:
		return StageFixRecords
	}
}

// AtTargetStage reports whether stageName meets or exceeds the domain's configured target_policy.
func AtTargetStage(dom store.Domain, stageName string) bool {
	target := dom.TargetPolicy
	if target == "" {
		target = StageReject
	}
	return StageRank(stageName) >= StageRank(target)
}

// NextStageFor returns the next stage allowed by RecordReport's move-forward flow.
// Standard order is always monitor -> quarantine -> reject; parked domains may skip straight to reject.
func NextStageFor(dom store.Domain) (string, bool) {
	if dom.ManagedByParent != "" {
		return "", false
	}
	if dom.IsParked {
		if dom.CurrentStage == StageReject {
			return "", false
		}
		return StageReject, true
	}
	if AtTargetStage(dom, dom.CurrentStage) {
		return "", false
	}
	switch dom.CurrentStage {
	case StageMonitor:
		return StageQuarantine, true
	case StageQuarantine:
		if dom.TargetPolicy == StageQuarantine {
			return "", false
		}
		return StageReject, true
	default:
		return "", false
	}
}

// ApplyCheckToDomain persists a DNS check outcome and updates the domain's stage,
// backdated tenure clock, regression flags, history, and review schedule.
// Transient outcomes (couldnt_check / still_updating) NEVER overwrite LastGoodCheckID or stage.
func ApplyCheckToDomain(
	ctx context.Context,
	st *store.Store,
	clk clock.Clock,
	dom store.Domain,
	out check.Outcome,
	settings Settings,
) (ApplyResult, error) {
	if clk == nil {
		clk = clock.RealClock{}
	}
	out.Record.DomainID = dom.ID
	savedCheck, err := st.SaveCheck(ctx, out.Record)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("save check: %w", err)
	}

	res := ApplyResult{
		SavedCheck:    savedCheck,
		PreviousStage: dom.CurrentStage,
	}

	attemptID := savedCheck.ID
	dom.LastAttemptCheckID = &attemptID

	// Transient errors and nameserver disagreements NEVER overwrite a good check or stage.
	if out.OverallStatus == "couldnt_check" || out.OverallStatus == "still_updating" {
		if err := st.UpdateDomain(ctx, dom); err != nil {
			return ApplyResult{}, fmt.Errorf("update domain attempt pointer: %w", err)
		}
		res.Domain = dom
		return res, nil
	}

	hadPreviousGood := dom.LastGoodCheckID != nil
	prevGoodID := dom.LastGoodCheckID
	prevStage := dom.CurrentStage
	goodID := savedCheck.ID
	dom.LastGoodCheckID = &goodID

	newStage := DeriveStageFromCheck(out, dom.IsParked)
	nowUTC := clk.NowUTC()
	dmarcSnap := firstDMARCRaw(out)

	// B7: Subdomains that inherit their DMARC policy from a parent have no gate, next record, or review.
	if out.DMARC.Inherited {
		dom.ManagedByParent = out.DMARC.ManagedByParent
		dom.CurrentStage = newStage
		dom.RegressionFlagged = false
		dom.RegressionSummary = ""
		if dom.StageSince == nil {
			dom.StageSince = &nowUTC
			dom.StageSinceSource = "dns"
		}
		if err := st.CloseOpenReviews(ctx, dom.ID, "inherited", "Managed by "+dom.ManagedByParent); err != nil {
			return ApplyResult{}, fmt.Errorf("close inherited subdomain reviews: %w", err)
		}
		if err := st.UpdateDomain(ctx, dom); err != nil {
			return ApplyResult{}, fmt.Errorf("update inherited domain: %w", err)
		}
		res.Domain = dom
		res.StageChanged = hadPreviousGood && prevStage != newStage
		return res, nil
	}

	dom.ManagedByParent = ""
	reports, err := st.ListReports(ctx, dom.ID)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("list reports for stage tenure: %w", err)
	}
	resetFloor := latestResetBoundary(ctx, st, dom.ID)

	switch {
	case !hadPreviousGood:
		dom.CurrentStage = newStage
		if newStage != StageFixRecords {
			since, src := ComputeStageSinceWithFloor(reports, newStage, nowUTC, settings.MaxBackdateGapDays, resetFloor)
			dom.StageSince = &since
			dom.StageSinceSource = src
			_, _ = st.AddStageHistory(ctx, store.StageHistoryEntry{
				DomainID:       dom.ID,
				OccurredAt:     nowUTC,
				EventType:      "initial_stage",
				ToStage:        newStage,
				Summary:        fmt.Sprintf("Initial live DNS check placed domain at %s.", StageLabel(newStage)),
				RecordSnapshot: dmarcSnap,
			})
			cadence := reviewCadenceForStage(dom, newStage, settings)
			if rev, rerr := review.ScheduleNextReview(ctx, st, clk, dom.ID, cadence, "initial_check", ""); rerr == nil {
				res.Review = &rev
			}
		} else {
			dom.StageSince = &nowUTC
			dom.StageSinceSource = "dns"
		}

	case StageRank(newStage) < StageRank(prevStage):
		// Regression: live DNS weakened or broke a record!
		dom.CurrentStage = newStage
		dom.StageSince = &nowUTC
		dom.StageSinceSource = "dns"
		dom.RegressionFlagged = true
		dom.RegressionSummary = fmt.Sprintf("Live DNS dropped from %s to %s.", StageLabel(prevStage), StageLabel(newStage))
		res.StageChanged = true
		res.RegressionDetected = true
		_, _ = st.AddStageHistory(ctx, store.StageHistoryEntry{
			DomainID:       dom.ID,
			OccurredAt:     nowUTC,
			EventType:      "regression",
			FromStage:      prevStage,
			ToStage:        newStage,
			Summary:        dom.RegressionSummary,
			RecordSnapshot: dmarcSnap,
		})

	case StageRank(newStage) > StageRank(prevStage):
		// C8: Live DNS already shows a later stage (even none -> reject changed outside the app).
		// Accept it, record it in history, and schedule a review.
		dom.CurrentStage = newStage
		dom.RegressionFlagged = false
		dom.RegressionSummary = ""
		since, src := ComputeStageSinceWithFloor(reports, newStage, nowUTC, settings.MaxBackdateGapDays, resetFloor)
		dom.StageSince = &since
		dom.StageSinceSource = src
		res.StageChanged = true
		res.ExternalAdvance = true

		summary := fmt.Sprintf("Live DNS moved from %s to %s.", StageLabel(prevStage), StageLabel(newStage))
		if prevStage == StageMonitor && newStage == StageReject {
			summary = "Live DNS moved directly from Monitor to Reject outside RecordReport (accepted)."
		} else if prevStage == StageFixRecords {
			if prevPol, ok := prevDMARCEffectivePolicy(ctx, st, prevGoodID); ok && prevPol == out.DMARC.EffectivePolicy {
				summary = fmt.Sprintf("Checks now pass. Domain placed at %s.", StageLabel(newStage))
			}
		}
		_, _ = st.AddStageHistory(ctx, store.StageHistoryEntry{
			DomainID:       dom.ID,
			OccurredAt:     nowUTC,
			EventType:      "stage_changed_external",
			FromStage:      prevStage,
			ToStage:        newStage,
			Summary:        summary,
			RecordSnapshot: dmarcSnap,
		})
		cadence := reviewCadenceForStage(dom, newStage, settings)
		if rev, rerr := review.ScheduleNextReview(ctx, st, clk, dom.ID, cadence, "external_dns_change", summary); rerr == nil {
			res.Review = &rev
		}

	default:
		// Same stage as before. Refresh backdated tenure if historical reports push StageSince earlier,
		// without ever crossing a rollback or regression boundary (F4).
		if newStage != StageFixRecords {
			dom.RegressionFlagged = false
			dom.RegressionSummary = ""
			anchor := nowUTC
			if dom.StageSince != nil && dom.StageSinceSource == "dns" {
				anchor = *dom.StageSince
			}
			since, src := ComputeStageSinceWithFloor(reports, newStage, anchor, settings.MaxBackdateGapDays, resetFloor)
			if dom.StageSince == nil || since.Before(*dom.StageSince) {
				dom.StageSince = &since
				dom.StageSinceSource = src
			}
		}
	}

	if err := st.UpdateDomain(ctx, dom); err != nil {
		return ApplyResult{}, fmt.Errorf("update domain after check: %w", err)
	}
	if res.StageChanged {
		_ = st.DeletePendingSuggestion(ctx, dom.ID)
	}
	res.Domain = dom
	return res, nil
}

// RefreshStageSinceFromReports recalculates a domain's backdated stage_since after new reports are imported,
// never crossing a rollback or regression boundary (F4).
func RefreshStageSinceFromReports(ctx context.Context, st *store.Store, dom store.Domain, settings Settings) (store.Domain, error) {
	if dom.CurrentStage == StageFixRecords || dom.ManagedByParent != "" {
		return dom, nil
	}
	reports, err := st.ListReports(ctx, dom.ID)
	if err != nil {
		return dom, err
	}
	anchor := dom.UpdatedAt
	if dom.StageSince != nil {
		anchor = *dom.StageSince
	}
	resetFloor := latestResetBoundary(ctx, st, dom.ID)
	since, src := ComputeStageSinceWithFloor(reports, dom.CurrentStage, anchor, settings.MaxBackdateGapDays, resetFloor)
	if dom.StageSince == nil || since.Before(*dom.StageSince) || (since.Equal(*dom.StageSince) && src != dom.StageSinceSource) {
		dom.StageSince = &since
		dom.StageSinceSource = src
		if err := st.UpdateDomain(ctx, dom); err != nil {
			return dom, err
		}
	}
	return dom, nil
}

// latestResetBoundary returns the most recent rollback or regression timestamp for domainID (F4).
func latestResetBoundary(ctx context.Context, st *store.Store, domainID int64) time.Time {
	if st == nil || domainID <= 0 {
		return time.Time{}
	}
	history, err := st.ListStageHistory(ctx, domainID)
	if err != nil {
		return time.Time{}
	}
	var latest time.Time
	for _, h := range history {
		if h.EventType == "rollback_confirmed" || h.EventType == "regression" {
			if latest.IsZero() || h.OccurredAt.After(latest) {
				latest = h.OccurredAt
			}
		}
	}
	return latest.UTC()
}

// ComputeStageSince determines when a domain entered stageName without a reset floor.
func ComputeStageSince(reports []store.Report, stageName string, dnsObservedAt time.Time, maxGapDays int) (time.Time, string) {
	return ComputeStageSinceWithFloor(reports, stageName, dnsObservedAt, maxGapDays, time.Time{})
}

// ComputeStageSinceWithFloor determines when a domain entered stageName, never backdating
// earlier than minFloor (such as a rollback or regression found by a recheck per F4).
func ComputeStageSinceWithFloor(reports []store.Report, stageName string, dnsObservedAt time.Time, maxGapDays int, minFloor time.Time) (time.Time, string) {
	if !minFloor.IsZero() && dnsObservedAt.Before(minFloor) {
		dnsObservedAt = minFloor
	}
	targetP := PolicyForStage(stageName)
	if targetP == "" || len(reports) == 0 {
		return dnsObservedAt.UTC(), "dns"
	}
	if maxGapDays <= 0 {
		maxGapDays = 7
	}

	type dayStatus struct {
		hasMatch    bool
		hasNonMatch bool
	}
	byDay := make(map[string]*dayStatus)
	var earliestReportDay time.Time

	for _, rep := range reports {
		days := report.CoveredUTCDays(rep.BeginTS, rep.EndTS)
		if len(days) == 0 {
			if d := report.RowUTCDay(rep.BeginTS, rep.EndTS); d != "" {
				days = []string{d}
			}
		}
		matches := reportMatchesStageForBackdating(rep, stageName, targetP)
		for _, dayStr := range days {
			t, err := time.Parse("2006-01-02", dayStr)
			if err != nil {
				continue
			}
			if earliestReportDay.IsZero() || t.Before(earliestReportDay) {
				earliestReportDay = t
			}
			ds := byDay[dayStr]
			if ds == nil {
				ds = &dayStatus{}
				byDay[dayStr] = ds
			}
			if matches {
				ds.hasMatch = true
			} else {
				ds.hasNonMatch = true
			}
		}
	}

	if earliestReportDay.IsZero() {
		return dnsObservedAt.UTC(), "dns"
	}

	anchorDay := truncateUTCDay(dnsObservedAt)
	if earliestReportDay.After(anchorDay) {
		return dnsObservedAt.UTC(), "dns"
	}

	gap := 0
	var earliestMatch time.Time

	for d := anchorDay; !d.Before(earliestReportDay); d = d.AddDate(0, 0, -1) {
		// F4: Never backdate across a rollback or regression timestamp.
		if !minFloor.IsZero() && d.Before(minFloor) {
			break
		}
		key := d.Format("2006-01-02")
		ds, ok := byDay[key]
		if !ok {
			gap++
			if gap > maxGapDays {
				break
			}
			continue
		}
		if ds.hasMatch && !ds.hasNonMatch {
			earliestMatch = d
			gap = 0
			continue
		}
		if ds.hasMatch && ds.hasNonMatch {
			// Transition day: policy changed on this day, so include this day and stop walking earlier.
			earliestMatch = d
			break
		}
		// Only non-matching reports on this day -> policy was different before this point.
		break
	}

	if !earliestMatch.IsZero() && earliestMatch.Before(dnsObservedAt.UTC()) && (minFloor.IsZero() || !earliestMatch.Before(minFloor)) {
		return earliestMatch.UTC(), "reports"
	}
	return dnsObservedAt.UTC(), "dns"
}

func reportMatchesStageForBackdating(rep store.Report, stageName, targetP string) bool {
	if !strings.EqualFold(strings.TrimSpace(rep.PublishedP), targetP) {
		return false
	}
	// Section A: Ignore historical reports with testing=y or pct < 100 when backdating quarantine/reject tenure.
	if stageName == StageQuarantine || stageName == StageReject {
		if strings.EqualFold(strings.TrimSpace(rep.PublishedTesting), "y") {
			return false
		}
		if rep.PublishedPct != nil && *rep.PublishedPct < 100 {
			return false
		}
	}
	return true
}

// StayAtStageOneMonth completes the open review with a required reason, logs history,
// and schedules a new review 1 calendar month later (Section 9).
func StayAtStageOneMonth(
	ctx context.Context,
	st *store.Store,
	clk clock.Clock,
	dom store.Domain,
	reason string,
	settings Settings,
) (store.Review, error) {
	if dom.ManagedByParent != "" {
		return store.Review{}, fmt.Errorf("domain is managed by %s", dom.ManagedByParent)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return store.Review{}, errors.New("a reason is required to stay at the current stage")
	}
	if clk == nil {
		clk = clock.RealClock{}
	}
	cadence := settings.ReviewMonthsChange
	if cadence < 1 {
		cadence = 1
	}
	rev, err := review.ScheduleNextReview(ctx, st, clk, dom.ID, cadence, "stay_one_month", reason)
	if err != nil {
		return store.Review{}, err
	}
	_, err = st.AddStageHistory(ctx, store.StageHistoryEntry{
		DomainID:   dom.ID,
		OccurredAt: clk.NowUTC(),
		EventType:  "stay_at_stage",
		FromStage:  dom.CurrentStage,
		ToStage:    dom.CurrentStage,
		Summary:    fmt.Sprintf("Chose to stay at %s for another %d month(s); next review due %s.", StageLabel(dom.CurrentStage), cadence, formatDateDisplay(rev.DueDate)),
		Reason:     reason,
	})
	return rev, err
}

func reviewCadenceForStage(dom store.Domain, stageName string, settings Settings) int {
	if AtTargetStage(dom, stageName) {
		if settings.ReviewMonthsTarget > 0 {
			return settings.ReviewMonthsTarget
		}
		return 3
	}
	if settings.ReviewMonthsChange > 0 {
		return settings.ReviewMonthsChange
	}
	return 1
}

func prevDMARCEffectivePolicy(ctx context.Context, st *store.Store, prevGoodID *int64) (string, bool) {
	if prevGoodID == nil {
		return "", false
	}
	prevChk, err := st.GetCheck(ctx, *prevGoodID)
	if err != nil || prevChk.DMARCStatus == "fail" || prevChk.DMARCStatus == "err" || prevChk.DMARCParsedJSON == "" {
		return "", false
	}
	var parsed dmarc.Record
	if err := json.Unmarshal([]byte(prevChk.DMARCParsedJSON), &parsed); err != nil {
		return "", false
	}
	if !parsed.HasP {
		for _, u := range parsed.RUA {
			if u.Valid {
				return "none", true
			}
		}
		return "", false
	}
	if prevChk.DMARCInherited && parsed.HasSP && parsed.SP != "" {
		return parsed.SP, true
	}
	if parsed.P == "" {
		return "", false
	}
	return parsed.P, true
}

func firstDMARCRaw(out check.Outcome) string {
	if len(out.DMARC.RawRecords) > 0 {
		return out.DMARC.RawRecords[0]
	}
	return ""
}

func truncateUTCDay(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

func formatDateDisplay(iso string) string {
	t, err := time.Parse("2006-01-02", strings.TrimSpace(iso))
	if err != nil {
		return iso
	}
	return t.Format("2 Jan 2006")
}
