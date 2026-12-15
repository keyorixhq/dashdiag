package collectors

import (
	"testing"
	"time"
)

// F30: under 24 hours left is 1 day, not "0 = EXPIRED".
func TestCeilDaysRemaining(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		d    time.Duration
		want int
	}{
		{6 * time.Hour, 1},
		{24 * time.Hour, 1},
		{25 * time.Hour, 2},
		{0, 0},
		{-time.Hour, 0},
	} {
		if got := ceilDaysRemaining(tc.d); got != tc.want {
			t.Errorf("ceilDaysRemaining(%v) = %d, want %d", tc.d, got, tc.want)
		}
	}
}
