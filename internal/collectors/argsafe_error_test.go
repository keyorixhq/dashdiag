package collectors

import (
	"errors"
	"strings"
	"testing"
)

func TestUnsafeArgError_Message(t *testing.T) {
	t.Parallel()

	err := newUnsafeArg("interface name", "eth0;rm -rf /")
	var ua *unsafeArgError
	if !errors.As(err, &ua) {
		t.Fatalf("newUnsafeArg must return an *unsafeArgError, got %T", err)
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "skipped: unsafe interface name") || !strings.Contains(msg, "eth0;rm -rf /") {
		t.Errorf("unexpected message %q", msg)
	}

	long := newUnsafeArg("path", strings.Repeat("x", 500)).Error()
	if len(long) > 120 {
		t.Errorf("an oversized value must be truncated in the message, got %d bytes", len(long))
	}
}
