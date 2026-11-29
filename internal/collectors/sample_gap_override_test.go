package collectors

import (
	"context"
	"testing"
	"time"
)

// TestSampleGapOverride pins the knob's contract: zero (production) keeps the
// nominal interval, a positive override replaces it for every rate collector's
// wait, and the wait still honours ctx cancellation.
func TestSampleGapOverride(t *testing.T) {
	prev := SampleGapOverride
	t.Cleanup(func() { SampleGapOverride = prev })

	SampleGapOverride = 0
	if got := sampleGap(time.Second); got != time.Second {
		t.Fatalf("zero override must keep the nominal gap, got %v", got)
	}

	SampleGapOverride = time.Millisecond
	if got := sampleGap(time.Second); got != time.Millisecond {
		t.Fatalf("override must replace the nominal gap, got %v", got)
	}
	start := time.Now()
	if err := sampleGapWait(context.Background(), 10*time.Second); err != nil {
		t.Fatalf("sampleGapWait: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("overridden wait took %v, the nominal 10s gap was not replaced", d)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	SampleGapOverride = time.Hour
	if err := sampleGapWait(ctx, time.Second); err == nil {
		t.Fatal("a cancelled ctx must end the wait with its error")
	}
}
