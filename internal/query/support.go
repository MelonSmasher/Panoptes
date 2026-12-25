package query

import "time"

// SupportWindow includes the last day of support. Clamp the sixth month
// to its last day instead of rolling a missing 31st into the next month.
func SupportWindow(now time.Time) (string, string) {
	y, m, d := now.UTC().Date()
	last := time.Date(y, m+7, 0, 0, 0, 0, 0, time.UTC)
	return now.UTC().Format(time.DateOnly), time.Date(y, m+6, min(d, last.Day()), 0, 0, 0, 0, time.UTC).Format(time.DateOnly)
}
