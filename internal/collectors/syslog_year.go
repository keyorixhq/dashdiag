package collectors

import "time"

// syslogYearFor places a year-less syslog timestamp (month/day/time parsed
// into year 0 or any placeholder year) in the year that puts it at or before
// now. Classic BSD syslog stamps carry no year, so stamping the current year
// on a "Dec 31" line read on Jan 1 yields a date ~a year in the future, which
// every "newer than cutoff" check then treats as recent. A stamp more than a
// day ahead of now (clock skew allowance) belongs to the previous year.
func syslogYearFor(stamp, now time.Time) time.Time {
	t := time.Date(now.Year(), stamp.Month(), stamp.Day(),
		stamp.Hour(), stamp.Minute(), stamp.Second(), 0, now.Location())
	if t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t
}
