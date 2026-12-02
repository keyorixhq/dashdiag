package models

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/source"
)

func TestReasonOfErr(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want string
	}{
		{"deadline", context.DeadlineExceeded, ReasonTimeout},
		{"wrapped deadline", fmt.Errorf("probing: %w", context.DeadlineExceeded), ReasonTimeout},
		{"not recorded", fmt.Errorf("replay: %w", source.ErrNotRecorded), ReasonNotRecorded},
		{"permission", fmt.Errorf("open /etc/shadow: %w", fs.ErrPermission), ReasonUnreadable},
		{"parse", fmt.Errorf("lsblk: %w", ErrParse), ReasonParse},
		{"unplaceable", errors.New("boom"), ReasonCollectorError},
		{"nil", nil, ReasonCollectorError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ReasonOfErr(tt.err); got != tt.want {
				t.Errorf("ReasonOfErr(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}
