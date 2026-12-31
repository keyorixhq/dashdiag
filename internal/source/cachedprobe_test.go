package source

import (
	"errors"
	"testing"
)

// CachedProbe is Cached with GlobProbe's gap rule: an unrecorded key fails
// like Cached but is not a recording gap; a recorded one is served without
// running produce.
func TestCachedProbe_Replay(t *testing.T) {
	b := NewBundle()
	b.PutCached("gpu/proc/1", []byte(`{"comm":"vllm"}`))
	rp := NewReplay(b)
	produce := func() ([]byte, error) { t.Fatal("produce ran on replay"); return nil, nil }

	got, err := CachedProbe(rp, "gpu/proc/1", produce)
	if err != nil || string(got) != `{"comm":"vllm"}` {
		t.Fatalf("recorded: %q, %v", got, err)
	}
	if _, err := CachedProbe(rp, "gpu/proc/2", produce); !errors.Is(err, ErrNotRecorded) {
		t.Fatalf("unrecorded: err = %v, want ErrNotRecorded", err)
	}
	if rp.Gaps() != 0 {
		t.Fatalf("gaps = %d after a probe, want 0", rp.Gaps())
	}
	if _, err := rp.Cached("gpu/proc/2", produce); !errors.Is(err, ErrNotRecorded) || rp.Gaps() != 1 {
		t.Errorf("Cached still counts: err %v gaps %d", err, rp.Gaps())
	}
}

func TestCachedProbe_LiveRunsProduce(t *testing.T) {
	got, err := CachedProbe(Live{}, "k", func() ([]byte, error) { return []byte("v"), nil })
	if err != nil || string(got) != "v" {
		t.Errorf("live: %q, %v", got, err)
	}
}
