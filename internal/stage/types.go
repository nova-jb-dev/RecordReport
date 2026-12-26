// Package stage implements RecordReport's live-DNS stage derivation, backdated tenure clock,
// 5-rule move-forward gate (with B2/B3/B6/B7/C7/C8 rules), next/rollback DMARC record builder,
// and semantic DNS confirmation.
package stage

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/nova-jb-dev/RecordReport/internal/dmarc"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// Domain stage enum values matching SQLite CHECK constraints.
const (
	StageFixRecords = "fix_records"
	StageMonitor    = "monitor"
	StageQuarantine = "quarantine"
	StageReject     = "reject"
)

// StageLabel returns the plain-English label for a stage.
func StageLabel(s string) string {
	switch s {
	case StageFixRecords:
		return "Fix records"
	case StageMonitor:
		return "Monitor"
	case StageQuarantine:
		return "Quarantine"
	case StageReject:
		return "Reject"
	default:
		return s
	}
}

// StageRank orders stages by enforcement strength for advancement/regression checks.
func StageRank(s string) int {
	switch s {
	case StageFixRecords:
		return 0
	case StageMonitor:
		return 1
	case StageQuarantine:
		return 2
	case StageReject:
		return 3
	default:
		return -1
	}
}

// PolicyForStage returns the DMARC p= policy corresponding to a live stage.
func PolicyForStage(s string) string {
	switch s {
	case StageMonitor:
		return "none"
	case StageQuarantine:
		return "quarantine"
	case StageReject:
		return "reject"
	default:
		return ""
	}
}

// Settings holds all configurable thresholds for move-forward rules and review cadences.
type Settings struct {
	StageDays          int
	ReportDaysNeeded   int
	ReportWindowDays   int
	PassRatePct        float64
	PassRateReportDays int
	LowVolumeMin       int64
	ReviewMonthsChange int
	ReviewMonthsTarget int
	MaxBackdateGapDays int
	UsualMailboxes     []string
}

// DefaultSettings returns the specification defaults from Section 8 & 9.
func DefaultSettings() Settings {
	return Settings{
		StageDays:          30,
		ReportDaysNeeded:   25,
		ReportWindowDays:   30,
		PassRatePct:        98.0,
		PassRateReportDays: 14,
		LowVolumeMin:       100,
		ReviewMonthsChange: 1,
		ReviewMonthsTarget: 3,
		MaxBackdateGapDays: 7,
		UsualMailboxes:     []string{"quarantine", "dmarcreports"},
	}
}

// DefaultReportMailbox returns the first configured usual mailbox from Settings,
// falling back to "quarantine" if none is configured.
func (s Settings) DefaultReportMailbox() string {
	for _, mb := range s.UsualMailboxes {
		mb = strings.ToLower(strings.TrimSpace(mb))
		if mb != "" {
			return mb
		}
	}
	return "quarantine"
}

// LoadSettings reads persisted settings from SQLite, falling back to DefaultSettings for missing keys.
func LoadSettings(ctx context.Context, st *store.Store) (Settings, error) {
	cfg := DefaultSettings()
	if st == nil {
		return cfg, nil
	}
	raw, err := st.ListSettings(ctx)
	if err != nil {
		return cfg, err
	}
	if v, ok := parseIntSetting(raw, "stage_days", 1, 365); ok {
		cfg.StageDays = v
	}
	if v, ok := parseIntSetting(raw, "report_days_needed", 1, 30); ok {
		cfg.ReportDaysNeeded = v
	}
	if v, ok := parseFloatSetting(raw, "pass_rate_pct", 50.0, 100.0); ok {
		cfg.PassRatePct = v
	}
	if v, ok := parseIntSetting(raw, "low_volume_min", 0, 1000000); ok {
		cfg.LowVolumeMin = int64(v)
	}
	if v, ok := parseIntSetting(raw, "review_months_change", 1, 12); ok {
		cfg.ReviewMonthsChange = v
	}
	if v, ok := parseIntSetting(raw, "review_months_target", 1, 12); ok {
		cfg.ReviewMonthsTarget = v
	}
	if s, ok := raw["usual_mailboxes"]; ok {
		if list := parseMailboxList(s); len(list) > 0 {
			cfg.UsualMailboxes = list
		}
	}
	return cfg, nil
}

func parseMailboxList(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var jsonList []string
	if strings.HasPrefix(trimmed, "[") && json.Unmarshal([]byte(trimmed), &jsonList) == nil {
		var clean []string
		for _, item := range jsonList {
			item = strings.ToLower(strings.TrimSpace(item))
			if item != "" {
				clean = append(clean, item)
			}
		}
		return clean
	}
	var out []string
	for _, part := range strings.Split(trimmed, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseIntSetting(m map[string]string, key string, minVal, maxVal int) (int, bool) {
	s, ok := m[key]
	if !ok {
		return 0, false
	}
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v < minVal || v > maxVal {
		return 0, false
	}
	return v, true
}

func parseFloatSetting(m map[string]string, key string, minVal, maxVal float64) (float64, bool) {
	s, ok := m[key]
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || v < minVal || v > maxVal {
		return 0, false
	}
	return v, true
}

// GateRule reports the pass/fail state of one of the 5 move-forward rules.
type GateRule struct {
	Number     int    `json:"number"`
	Title      string `json:"title"`
	Passed     bool   `json:"passed"`
	Waiting    bool   `json:"waiting,omitempty"`
	Summary    string `json:"summary"`
	ActionHint string `json:"actionHint,omitempty"`
}

// SenderGateStatus explains a genuine sender's pass-rate evaluation in Rule 4.
type SenderGateStatus struct {
	SenderID       int64   `json:"senderId"`
	DisplayName    string  `json:"displayName"`
	WindowUsed     string  `json:"windowUsed"`
	TotalMessages  int64   `json:"totalMessages"`
	DMARCPassCount int64   `json:"dmarcPassCount"`
	DMARCPassPct   float64 `json:"dmarcPassPct"`
	DKIMPassCount  int64   `json:"dkimPassCount"`
	DKIMPassPct    float64 `json:"dkimPassPct"`
	Reason         string  `json:"reason"`
}

// SiblingUnmatchedNotice is shown beside a non-matching sender row when only the matching
// row of the same sending service is marked Genuine, revealing how many emails failed to match (F2).
type SiblingUnmatchedNotice struct {
	UnmatchedSenderID   int64  `json:"unmatchedSenderId"`
	UnmatchedSenderName string `json:"unmatchedSenderName"`
	MatchingSenderID    int64  `json:"matchingSenderId"`
	MatchingSenderName  string `json:"matchingSenderName"`
	UnmatchedMessages   int64  `json:"unmatchedMessages"`
	Message             string `json:"message"`
}

// GateEvaluation holds the complete move-forward decision for a domain.
type GateEvaluation struct {
	Applicable            bool                     `json:"applicable"`
	NotApplicableReason   string                   `json:"notApplicableReason,omitempty"`
	ManagedByParent       string                   `json:"managedByParent,omitempty"`
	CurrentStage          string                   `json:"currentStage"`
	NextStage             string                   `json:"nextStage,omitempty"`
	ParkedFastPath        bool                     `json:"parkedFastPath"`
	AllPassed             bool                     `json:"allPassed"`
	CanMoveForward        bool                     `json:"canMoveForward"`
	Rules                 []GateRule               `json:"rules,omitempty"`
	DaysAtStage           int                      `json:"daysAtStage"`
	CoveredDaysIn30       int                      `json:"coveredDaysIn30"`
	UnclassifiedSenders   []string                 `json:"unclassifiedSenders,omitempty"`
	FailingGenuineSenders []SenderGateStatus       `json:"failingGenuineSenders,omitempty"`
	DKIMBlockedSenders    []SenderGateStatus       `json:"dkimBlockedSenders,omitempty"`
	QuietSenderNotes      []string                 `json:"quietSenderNotes,omitempty"`
	SiblingNotices        []SiblingUnmatchedNotice `json:"siblingNotices,omitempty"`
	GenuineMessages30d    int64                    `json:"genuineMessages30d"`
	LowVolumeWarning      bool                     `json:"lowVolumeWarning"`
	LowVolumeMessage      string                   `json:"lowVolumeMessage,omitempty"`
}

// RecordPart represents one tag=value segment of a suggested DMARC record so the UI can highlight changes safely.
type RecordPart struct {
	Tag     string `json:"tag"`
	Value   string `json:"value"`
	Raw     string `json:"raw"`
	Changed bool   `json:"changed"`
}

// SuggestedRecord holds a generated next or rollback DMARC TXT record (and parked SPF record if applicable).
type SuggestedRecord struct {
	Host            string       `json:"host"`
	Value           string       `json:"value"`
	TargetStage     string       `json:"targetStage"`
	TargetPolicy    string       `json:"targetPolicy"`
	Parts           []RecordPart `json:"parts"`
	Expected        dmarc.Record `json:"expected"`
	NPOmittedReason string       `json:"npOmittedReason,omitempty"`
	SPFRecord       string       `json:"spfRecord,omitempty"`
}

// SemanticCompareResult describes whether a live DNS DMARC record means the same as an expected record.
type SemanticCompareResult struct {
	Match       bool     `json:"match"`
	Notes       []string `json:"notes,omitempty"`
	Differences []string `json:"differences,omitempty"`
}

// ApplyResult summarises what changed after applying a live DNS check to a stored domain.
type ApplyResult struct {
	Domain             store.Domain
	SavedCheck         store.CheckRecord
	StageChanged       bool
	PreviousStage      string
	ExternalAdvance    bool
	RegressionDetected bool
	Review             *store.Review
}

// ConfirmOptions controls stage confirmation (standard move, override, or rollback).
type ConfirmOptions struct {
	Override       bool
	OverrideReason string
	LowVolumeAck   bool
	IsRollback     bool
	RollbackReason string
}

// ConfirmResult reports the result of "I've published it, check DNS".
type ConfirmResult struct {
	Confirmed   bool
	Status      string // "confirmed", "mismatch", "couldnt_check", "still_updating", "rejected"
	Domain      store.Domain
	Review      *store.Review
	LiveRaw     string
	ExpectedRaw string
	Notes       []string
	Differences []string
	ErrorDetail string
}
