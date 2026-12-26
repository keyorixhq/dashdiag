//go:build linux

package collectors

import (
	"fmt"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

func TestDRMCards_NumericOrderNoConnectors(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob(gpuDRMCardGlob, []string{
			"/sys/class/drm/card0", "/sys/class/drm/card0-DP-1", "/sys/class/drm/card10",
			"/sys/class/drm/card10-HDMI-A-1", "/sys/class/drm/card2", "/sys/class/drm/cardX",
			"/sys/class/drm/card",
		})
	})
	want := "[/sys/class/drm/card0 /sys/class/drm/card2 /sys/class/drm/card10]"
	if got := fmt.Sprint(drmCards()); got != want {
		t.Errorf("drmCards = %s, want %s", got, want)
	}
}

// TestDRMCards_OlderBundle: a bundle captured before the widened pattern has
// only the single-digit listing. Replay uses it and records no gap.
func TestDRMCards_OlderBundle(t *testing.T) {
	rp := withReplay(t, func(b *source.Bundle) {
		b.PutGlob(gpuDRMCardGlobLegacy, []string{"/sys/class/drm/card0", "/sys/class/drm/card1"})
	})
	if got := fmt.Sprint(drmCards()); got != "[/sys/class/drm/card0 /sys/class/drm/card1]" {
		t.Errorf("drmCards = %s", got)
	}
	if rp.Gaps() != 0 {
		t.Errorf("Gaps = %d, want 0", rp.Gaps())
	}
}

// TestDRMCards_NeitherRecorded: a genuine gap stays a gap (and nil, no panic).
func TestDRMCards_NeitherRecorded(t *testing.T) {
	rp := withReplay(t, func(*source.Bundle) {})
	if got := drmCards(); got != nil {
		t.Errorf("drmCards = %v, want nil", got)
	}
	if rp.Gaps() != 1 {
		t.Errorf("Gaps = %d, want 1", rp.Gaps())
	}
}

func TestIsDRMCardName(t *testing.T) {
	for name, want := range map[string]bool{
		"card0": true, "card64": true, "card0-Virtual-1": false, "card": false,
		"cardX": false, "renderD128": false, "card1-DP-2": false, "version": false,
	} {
		if got := isDRMCardName(name); got != want {
			t.Errorf("isDRMCardName(%q) = %v, want %v", name, got, want)
		}
	}
}
