package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// An unsynchronized clock that is only WARN still explains a failing TLS
// certificate; a failed-login WARN next to it is too common to pair with.
func TestRuleClockSkewTLSAuthUnsyncedWarn(t *testing.T) {
	const rule = "Clock Skew Breaking TLS/Auth"
	tls := Correlate([]models.Insight{
		ins("WARN", "Clock", "NTP is not synchronized — offset to a time source not measured"),
		ins("CRIT", "TLS", "certificate expired"),
	})
	if c := corrByName(tls, rule); c == nil || c.Level != "CRIT" {
		t.Fatalf("unsynced WARN + TLS CRIT: want CRIT correlation, got %+v", tls)
	}
	auth := Correlate([]models.Insight{
		ins("WARN", "Clock", "NTP is not synchronized — offset to a time source not measured"),
		ins("WARN", "Auth", "repeated auth failures"),
	})
	if corrByName(auth, rule) != nil {
		t.Errorf("unsynced WARN + Auth WARN must not fire, got %+v", auth)
	}
	rtc := Correlate([]models.Insight{
		ins("WARN", "Clock", "RTC is in local timezone — NTP reports unsync (common on dual-boot with Windows)"),
		ins("CRIT", "TLS", "certificate expired"),
	})
	if corrByName(rtc, rule) != nil {
		t.Errorf("RTC-local WARN is not a skewed clock, got %+v", rtc)
	}
}
