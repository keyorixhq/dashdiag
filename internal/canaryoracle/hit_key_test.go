package canaryoracle

import "testing"

func TestHitKey(t *testing.T) {
	t.Parallel()

	a := Hit{Surface: "stdout", Label: "db-password", Variant: "base64"}
	if got, want := a.Key(), "stdout|db-password|base64"; got != want {
		t.Errorf("Key() = %q, want %q", got, want)
	}
	// Offset and snippet must not leak into the identity of a hit.
	b := a
	b.Offset, b.Snippet = 42, "…redacted…"
	if a.Key() != b.Key() {
		t.Errorf("Key() must ignore offset/snippet: %q vs %q", a.Key(), b.Key())
	}
	if a.Key() == (Hit{Surface: "stderr", Label: "db-password", Variant: "base64"}).Key() {
		t.Error("different surfaces must have different keys")
	}
}
