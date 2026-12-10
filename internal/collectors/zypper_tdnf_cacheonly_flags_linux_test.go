package collectors

import "testing"

// TestZypperTDNFCacheOnlyFlagValues pins the flag spellings, so the constants
// the call sites use cannot drift away from what
// TestZypperCallSitesUseNoRefresh / TestTDNFCallSitesUseCacheOnly accept.
// It lives in a linux-only file because the constants do.
func TestZypperTDNFCacheOnlyFlagValues(t *testing.T) {
	if zypperNoRefresh != "--no-refresh" {
		t.Errorf("zypperNoRefresh = %q, want --no-refresh", zypperNoRefresh)
	}
	if tdnfCacheOnly != "-C" {
		t.Errorf("tdnfCacheOnly = %q, want -C", tdnfCacheOnly)
	}
}
