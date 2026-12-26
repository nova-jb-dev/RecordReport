package report

import "time"

const (
	secondsPerDay      = int64(86400)
	minCoverageSeconds = int64(43200) // 12 hours (B6)
)

// CoveredUTCDays returns every UTC calendar date (YYYY-MM-DD) for which the report's
// [beginTS, endTS] range spans at least 12 hours (B6).
// End times written as 23:59:59 (endTS % 86400 == 86399) are treated inclusively (+1s),
// matching common DMARC reporters alongside next-midnight (00:00:00) end timestamps.
func CoveredUTCDays(beginTS, endTS int64) []string {
	if endTS < beginTS || beginTS <= 0 {
		return nil
	}
	effEnd := endTS
	// Inclusive end-of-day convention (e.g. 00:00:00 .. 23:59:59 -> 86400s).
	if effEnd%secondsPerDay == secondsPerDay-1 {
		effEnd++
	}
	if effEnd <= beginTS {
		return nil
	}

	firstDayStart := (beginTS / secondsPerDay) * secondsPerDay
	lastDayStart := ((effEnd - 1) / secondsPerDay) * secondsPerDay

	var days []string
	for dayStart := firstDayStart; dayStart <= lastDayStart; dayStart += secondsPerDay {
		dayEnd := dayStart + secondsPerDay
		overlapStart := beginTS
		if dayStart > overlapStart {
			overlapStart = dayStart
		}
		overlapEnd := effEnd
		if dayEnd < overlapEnd {
			overlapEnd = dayEnd
		}
		if overlapEnd-overlapStart >= minCoverageSeconds {
			days = append(days, time.Unix(dayStart, 0).UTC().Format("2006-01-02"))
		}
	}
	return days
}

// RowUTCDay returns the canonical single UTC day (YYYY-MM-DD) stored on report_rows.
func RowUTCDay(beginTS, endTS int64) string {
	if endTS < beginTS {
		return time.Unix(beginTS, 0).UTC().Format("2006-01-02")
	}
	effEnd := endTS
	if effEnd%secondsPerDay == secondsPerDay-1 {
		effEnd++
	}
	mid := beginTS + (effEnd-beginTS)/2
	// For an exact single-day [00:00:00, 24:00:00) report, mid is 12:00:00 on that UTC day.
	return time.Unix(mid, 0).UTC().Format("2006-01-02")
}
