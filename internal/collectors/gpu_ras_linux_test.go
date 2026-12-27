//go:build linux

package collectors

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// TestCollectAMDGPUs_ReadsRAS: the collector attaches the counters to the
// device it reads them for.
func TestCollectAMDGPUs_ReadsRAS(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		seedRAS(b, map[string]string{"umc_err_count": "ue: 1\nce: 0\nde: 0\n"}, strp(""))
	})
	devices := collectAMDGPUs([]string{"/sys/class/drm/card1"}, false)
	if len(devices) != 1 || devices[0].RAS == nil || len(devices[0].RAS.Blocks) != 1 || devices[0].RAS.Blocks[0].UE != 1 {
		t.Fatalf("devices = %+v, want one device with umc ue=1", devices)
	}
}
