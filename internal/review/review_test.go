package review

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nova-jb-dev/RecordReport/internal/clock"
	"github.com/nova-jb-dev/RecordReport/internal/store"
)

func TestNextReviewDate_MonthEndsLeapYearsWeekendsAndDST(t *testing.T) {
	// Use explicit FixedZone and LoadLocation-safe tests so DST spring-forward/fall-back works offline too.
	london, err := time.LoadLocation("Europe/London")
	if err != nil {
		// Fallback on minimal systems without tzdata: construct BST/GMT offsets explicitly.
		london = time.FixedZone("BST", 3600)
	}

	tests := []struct {
		name   string
		from   time.Time
		months int
		want   string
	}{
		{
			name:   "31 Jan non-leap year lands on Friday 28 Feb",
			from:   time.Date(2025, 1, 31, 14, 0, 0, 0, time.UTC),
			months: 1,
			want:   "2025-02-28",
		},
		{
			name:   "31 Jan 2026 lands on Saturday 28 Feb and shifts to Monday 2 Mar",
			from:   time.Date(2026, 1, 31, 14, 0, 0, 0, time.UTC),
			months: 1,
			want:   "2026-03-02",
		},
		{
			name:   "31 Jan 2027 lands on Sunday 28 Feb and shifts to Monday 1 Mar",
			from:   time.Date(2027, 1, 31, 14, 0, 0, 0, time.UTC),
			months: 1,
			want:   "2027-03-01",
		},
		{
			name:   "31 Jan leap year 2028 lands on Tuesday 29 Feb",
			from:   time.Date(2028, 1, 31, 9, 0, 0, 0, time.UTC),
			months: 1,
			want:   "2028-02-29",
		},
		{
			name:   "31 Mar clamps to 30 Apr",
			from:   time.Date(2026, 3, 31, 10, 0, 0, 0, time.UTC),
			months: 1,
			want:   "2026-04-30",
		},
		{
			name:   "Saturday direct landing shifts to Monday",
			from:   time.Date(2026, 5, 13, 12, 0, 0, 0, time.UTC), // 2026-06-13 is Saturday
			months: 1,
			want:   "2026-06-15",
		},
		{
			name:   "Sunday direct landing shifts to Monday",
			from:   time.Date(2026, 5, 14, 12, 0, 0, 0, time.UTC), // 2026-06-14 is Sunday
			months: 1,
			want:   "2026-06-15",
		},
		{
			name:   "3-month target cadence across year boundary into leap year Feb",
			from:   time.Date(2027, 11, 30, 16, 0, 0, 0, time.UTC),
			months: 3,
			want:   "2028-02-29",
		},
		{
			name:   "UK DST spring forward late night keeps exact local calendar day",
			from:   time.Date(2026, 2, 28, 23, 30, 0, 0, london), // +1 month -> 2026-03-28 (Sat) -> Mon 2026-03-30 (after clocks spring forward 29 Mar)
			months: 1,
			want:   "2026-03-30",
		},
		{
			name:   "UK DST fall back date shifts Sunday 25 Oct to Monday 26 Oct",
			from:   time.Date(2026, 9, 25, 23, 30, 0, 0, london), // +1 month -> 2026-10-25 (Sun, clocks go back) -> Mon 2026-10-26
			months: 1,
			want:   "2026-10-26",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NextReviewDate(tc.from, tc.months)
			if got != tc.want {
				t.Fatalf("NextReviewDate(%s, %d) = %s, want %s", tc.from.Format(time.RFC3339), tc.months, got, tc.want)
			}
		})
	}
}

func TestB5_ICSAlertAt9AMAndUniqueRandomUUID(t *testing.T) {
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}@recordreport\.local$`)

	uid1, err := NewCalendarUID()
	if err != nil {
		t.Fatalf("NewCalendarUID 1: %v", err)
	}
	uid2, err := NewCalendarUID()
	if err != nil {
		t.Fatalf("NewCalendarUID 2: %v", err)
	}
	if !uuidRe.MatchString(uid1) || !uuidRe.MatchString(uid2) {
		t.Fatalf("calendar UIDs must be random UUID v4 values, got %q and %q", uid1, uid2)
	}
	if uid1 == uid2 {
		t.Fatalf("two calls to NewCalendarUID produced duplicate UID %q", uid1)
	}
	if strings.Contains(uid1, "review-") {
		t.Fatalf("calendar UID must not use deterministic review-<id> format: %q", uid1)
	}

	ics, err := BuildICS(ICSOptions{
		DomainFQDN:     "northgate.example",
		DueDate:        "2026-06-15",
		CalendarUID:    uid1,
		Sequence:       2,
		StageLabel:     "Quarantine",
		GeneratedAtUTC: time.Date(2026, 5, 15, 10, 30, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("BuildICS: %v", err)
	}

	// Verify CRLF line endings everywhere (no bare LF).
	if strings.Contains(strings.ReplaceAll(ics, "\r\n", ""), "\n") {
		t.Fatal("ICS file contains bare LF line endings instead of RFC 5545 CRLF")
	}

	// Verify B5 alert trigger is PT9H (9am on the review day), NEVER -PT9H (3pm day before).
	if !strings.Contains(ics, "\r\nTRIGGER:PT9H\r\n") {
		t.Fatalf("ICS missing TRIGGER:PT9H alert:\n%s", ics)
	}
	if strings.Contains(ics, "TRIGGER:-PT9H") {
		t.Fatalf("ICS must not contain negative trigger -PT9H:\n%s", ics)
	}

	for _, mustHave := range []string{
		"UID:" + uid1,
		"SEQUENCE:2",
		"DTSTART;VALUE=DATE:20260615",
		"DTEND;VALUE=DATE:20260616",
		"SUMMARY:DMARC review: northgate.example",
	} {
		if !strings.Contains(ics, mustHave) {
			t.Errorf("ICS missing %q:\n%s", mustHave, ics)
		}
	}

	// Verify ScheduleNextReview keeps fixed UID and increments SEQUENCE across review cycles.
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 5, 15, 9, 0, 0, 0, time.UTC), time.UTC)
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"), filepath.Join(dir, "backups"), clk)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	dom, err := st.CreateDomain(ctx, 0, "northgate.example", "northgate.example")
	if err != nil {
		t.Fatalf("create domain: %v", err)
	}

	rev1, err := ScheduleNextReview(ctx, st, clk, dom.ID, 1, "stage_confirmed", "")
	if err != nil {
		t.Fatalf("schedule review 1: %v", err)
	}
	if rev1.ICSSequence != 0 || !uuidRe.MatchString(rev1.CalendarUID) {
		t.Fatalf("unexpected rev1: %+v", rev1)
	}

	clk.Advance(31 * 24 * time.Hour)
	rev2, err := ScheduleNextReview(ctx, st, clk, dom.ID, 3, "stage_confirmed", "")
	if err != nil {
		t.Fatalf("schedule review 2: %v", err)
	}
	if rev2.CalendarUID != rev1.CalendarUID {
		t.Fatalf("calendar UID changed across review update: %q != %q", rev2.CalendarUID, rev1.CalendarUID)
	}
	if rev2.ICSSequence != 1 {
		t.Fatalf("expected ICSSequence=1 on second review, got %d", rev2.ICSSequence)
	}
}
