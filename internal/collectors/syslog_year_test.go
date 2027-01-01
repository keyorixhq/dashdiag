package collectors

import (
	"testing"
	"time"
)

func TestSyslogYearFor(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 0, 30, 0, 0, time.UTC)
	cases := []struct {
		name  string
		stamp string
		want  time.Time
	}{
		{"dec31 read on jan1 is previous year", "Dec 31 22:57:29", time.Date(2026, 12, 31, 22, 57, 29, 0, time.UTC)},
		{"dec30 read on jan1 is previous year", "Dec 30 00:57:29", time.Date(2026, 12, 30, 0, 57, 29, 0, time.UTC)},
		{"same day earlier is current year", "Jan  1 00:10:00", time.Date(2027, 1, 1, 0, 10, 0, 0, time.UTC)},
		{"small forward skew stays current year", "Jan  1 12:00:00", time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)},
		{"mid-year line is current year", "Jan  1 00:00:00", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			stamp, err := time.Parse("Jan _2 15:04:05", c.stamp)
			if err != nil {
				t.Fatal(err)
			}
			if got := syslogYearFor(stamp, now); !got.Equal(c.want) {
				t.Errorf("syslogYearFor(%q) = %v, want %v", c.stamp, got, c.want)
			}
		})
	}
}

func TestSyslogYearFor_FarFutureIsPreviousYear(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 3, 10, 12, 0, 0, 0, time.UTC)
	stamp := time.Date(0, time.November, 5, 8, 0, 0, 0, time.UTC)
	want := time.Date(2026, 11, 5, 8, 0, 0, 0, time.UTC)
	if got := syslogYearFor(stamp, now); !got.Equal(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
