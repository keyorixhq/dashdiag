//go:build linux

package collectors

import (
	"context"
	"testing"
	"time"
)

// TestSampleAMDBusyHonoursSampleGap: the wait between the two GPU busy samples used to be a
// fixed 1 s, so every fuzz input that reached an AMD card paid it even with SampleGapOverride
// set. With the override the sampler must return in far less than the production second;
// without it the production timing is unchanged (sampleGap returns its argument).
func TestSampleAMDBusyHonoursSampleGap(t *testing.T) {
	prev := SampleGapOverride
	t.Cleanup(func() { SampleGapOverride = prev })

	SampleGapOverride = 5 * time.Millisecond
	ch := make(chan []busySample, 1)
	start := time.Now()
	sampleAMDBusy(context.Background(), nil, ch)
	<-ch
	if el := time.Since(start); el > 300*time.Millisecond {
		t.Fatalf("sampleAMDBusy took %v with SampleGapOverride=5ms: the 1 s wait ignores the override", el)
	}

	SampleGapOverride = 0
	if got := sampleGap(time.Second); got != time.Second {
		t.Fatalf("production sample gap changed: sampleGap(1s) = %v", got)
	}
	if got := sampleGap(500 * time.Millisecond); got != 500*time.Millisecond {
		t.Fatalf("production sample gap changed: sampleGap(500ms) = %v", got)
	}
}
