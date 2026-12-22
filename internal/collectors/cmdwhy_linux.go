//go:build linux

package collectors

import (
	"context"
	"errors"
	"io/fs"
	"strings"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// runCmdWhy is runCmd that also classifies a failure as a models.Reason* value,
// so a caller can tell a permission failure (only root can fix it) from a
// timeout or a missing/failing tool. Only a permission failure is ReasonUnreadable;
// the kind is "" on success. A non-zero exit is a permission failure when the
// tool's stderr says so, since a tool reports EACCES/EPERM only as text.
func runCmdWhy(ctx context.Context, name string, args ...string) (out, kind string, err error) {
	res, err := curSource().Run(ctx, name, args...)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrPermission):
			return "", models.ReasonUnreadable, err
		case errors.Is(err, context.DeadlineExceeded):
			return "", models.ReasonTimeout, err
		}
		return "", models.ReasonCollectorError, err
	}
	if res.ExitCode != 0 {
		low := strings.ToLower(string(res.Stderr))
		if strings.Contains(low, "operation not permitted") || strings.Contains(low, "permission denied") ||
			strings.Contains(low, "insufficient permissions") {
			return "", models.ReasonUnreadable, &cmdError{name: name, code: res.ExitCode}
		}
		if ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", models.ReasonTimeout, &cmdError{name: name, code: res.ExitCode}
		}
		return "", models.ReasonCollectorError, &cmdError{name: name, code: res.ExitCode}
	}
	return string(res.Stdout), "", nil
}

// worseFailureKind picks which of two failure kinds to report when several
// attempts failed: a permission failure explains the others, then a timeout.
func worseFailureKind(a, b string) string {
	for _, k := range []string{models.ReasonUnreadable, models.ReasonTimeout} {
		if a == k || b == k {
			return k
		}
	}
	if a != "" {
		return a
	}
	return b
}
