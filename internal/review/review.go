// Package review computes review due dates and builds RFC 5545 Outlook calendar (.ics) files.
package review

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/appinfo"
	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

// ICSOptions specifies all fields required to generate an RFC 5545 review reminder.
type ICSOptions struct {
	DomainFQDN     string
	DueDate        string // YYYY-MM-DD
	CalendarUID    string
	Sequence       int
	StageLabel     string
	GeneratedAtUTC time.Time
}

// NextReviewDate adds calendar months to fromLocal's calendar date (clamping month-end overflow
// such as 31 January -> 28/29 February), then moves Saturday or Sunday to Monday.
// Pure calendar arithmetic avoids DST spring-forward/fall-back off-by-one errors.
func NextReviewDate(fromLocal time.Time, months int) string {
	if months < 1 {
		months = 1
	}
	y, m, d := fromLocal.Date()
	candidate := addCalendarMonths(y, m, d, months)
	switch candidate.Weekday() {
	case time.Saturday:
		candidate = candidate.AddDate(0, 0, 2)
	case time.Sunday:
		candidate = candidate.AddDate(0, 0, 1)
	}
	return candidate.Format("2006-01-02")
}

func addCalendarMonths(year int, month time.Month, day int, months int) time.Time {
	totalMonths := year*12 + int(month-1) + months
	targetYear := totalMonths / 12
	targetMonth := time.Month(totalMonths%12 + 1)
	maxDay := daysInMonth(targetYear, targetMonth)
	if day > maxDay {
		day = maxDay
	}
	return time.Date(targetYear, targetMonth, day, 0, 0, 0, 0, time.UTC)
}

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// NewCalendarUID generates a globally unique random UUID v4 calendar identifier (B5),
// avoiding deterministic IDs that would collide across different copies of the app.
func NewCalendarUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate random calendar uid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // RFC 4122/9562 version 4
	b[8] = (b[8] & 0x3f) | 0x80 // Variant 10
	return fmt.Sprintf(
		"%08x-%04x-%04x-%04x-%012x@recordreport.local",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16],
	), nil
}

// BuildICS creates an RFC 5545 all-day calendar file with a 9am on-the-day alert (TRIGGER:PT9H, B5),
// fixed UID and incremented SEQUENCE so Outlook updates the same entry, CRLF line endings,
// and no client data beyond the domain name.
func BuildICS(opts ICSOptions) (string, error) {
	domain := sanitiseInline(opts.DomainFQDN)
	if domain == "" {
		return "", errors.New("domain name is required for calendar export")
	}
	uid := sanitiseInline(opts.CalendarUID)
	if uid == "" {
		return "", errors.New("calendar UID is required for calendar export")
	}
	due, err := time.Parse("2006-01-02", strings.TrimSpace(opts.DueDate))
	if err != nil {
		return "", fmt.Errorf("invalid review due date %q: %w", opts.DueDate, err)
	}
	if opts.Sequence < 0 {
		opts.Sequence = 0
	}
	genAt := opts.GeneratedAtUTC.UTC()
	if genAt.IsZero() {
		genAt = time.Now().UTC()
	}

	stageText := sanitiseInline(opts.StageLabel)
	summary := "DMARC review: " + domain
	desc := fmt.Sprintf("Review DMARC reports and DNS records for %s.", domain)
	if stageText != "" {
		desc = fmt.Sprintf("Review DMARC reports and DNS records for %s (current stage: %s).", domain, stageText)
	}

	dtStart := due.Format("20060102")
	dtEnd := due.AddDate(0, 0, 1).Format("20060102")
	dtStamp := genAt.Format("20060102T150405Z")

	lines := []string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"PRODID:-//Brackley Dev//RecordReport " + appinfo.Version + "//DMARC Review//EN",
		"CALSCALE:GREGORIAN",
		"METHOD:PUBLISH",
		"BEGIN:VEVENT",
		"UID:" + uid,
		fmt.Sprintf("SEQUENCE:%d", opts.Sequence),
		"DTSTAMP:" + dtStamp,
		"DTSTART;VALUE=DATE:" + dtStart,
		"DTEND;VALUE=DATE:" + dtEnd,
		"SUMMARY:" + escapeICSText(summary),
		"DESCRIPTION:" + escapeICSText(desc),
		"TRANSP:TRANSPARENT",
		"BEGIN:VALARM",
		"ACTION:DISPLAY",
		"DESCRIPTION:" + escapeICSText(summary),
		// B5: all-day event starts at 00:00, so +PT9H alerts at 9:00am on the review day itself.
		"TRIGGER:PT9H",
		"END:VALARM",
		"END:VEVENT",
		"END:VCALENDAR",
	}

	var sb strings.Builder
	for _, line := range lines {
		sb.WriteString(foldICSLine(line))
		sb.WriteString("\r\n")
	}
	return sb.String(), nil
}

// ScheduleNextReview closes any open review for domainID and creates the next scheduled review,
// reusing the domain's existing random UUID calendar_uid (or minting a fresh one) and incrementing sequence.
func ScheduleNextReview(
	ctx context.Context,
	st *store.Store,
	clk clock.Clock,
	domainID int64,
	cadenceMonths int,
	completionKind string,
	reason string,
) (store.Review, error) {
	if clk == nil {
		clk = clock.RealClock{}
	}
	uid, err := NewCalendarUID()
	if err != nil {
		return store.Review{}, err
	}
	dueDate := NextReviewDate(clk.NowLocal(), cadenceMonths)
	return st.UpsertOpenReview(ctx, domainID, uid, dueDate, cadenceMonths, completionKind, reason)
}

// DueStatus classifies a YYYY-MM-DD review due date relative to todayLocal.
// Returns status ("overdue", "due_today", "due_soon", "upcoming") and days until due (negative when overdue).
func DueStatus(dueDate string, todayLocal time.Time) (string, int) {
	due, err := time.Parse("2006-01-02", strings.TrimSpace(dueDate))
	if err != nil {
		return "upcoming", 0
	}
	y, m, d := todayLocal.Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	days := int(due.Sub(today) / (24 * time.Hour))
	switch {
	case days < 0:
		return "overdue", days
	case days == 0:
		return "due_today", 0
	case days <= 7:
		return "due_soon", days
	default:
		return "upcoming", days
	}
}

func sanitiseInline(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func escapeICSText(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, ";", `\;`)
	s = strings.ReplaceAll(s, ",", `\,`)
	return s
}

// foldICSLine folds lines longer than 75 octets per RFC 5545 §3.1 without splitting UTF-8 runes.
func foldICSLine(line string) string {
	const maxOctets = 75
	if len(line) <= maxOctets {
		return line
	}
	var out strings.Builder
	curLen := 0
	for _, r := range line {
		rLen := len(string(r))
		if curLen+rLen > maxOctets {
			out.WriteString("\r\n ")
			curLen = 1
		}
		out.WriteRune(r)
		curLen += rLen
	}
	return out.String()
}
