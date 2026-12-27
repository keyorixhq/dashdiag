package runner

import (
	"fmt"

	"github.com/keyorixhq/dashdiag/internal/source"
)

// sanitizeResult is the ingestion boundary for collector output. Everything a
// collector returns was read from the host or a service the host talks to, so
// every string in Result.Data and the text of Result.Err is passed through
// source.SanitizeText (control characters, escape sequences and bidirectional
// formatting removed; newlines and tabs kept) before any other package sees it.
// Renderers still sanitize on output; this makes the model itself safe to print,
// log or serialize, including fields a renderer was never taught about.
//
// A result holding a NaN or Inf anywhere is treated the same way (see below).
//
// If the walk cannot finish, the data is dropped and the collector reports an
// error, which analysis turns into an "unverified" insight: never raw data.
func sanitizeResult(r Result) Result {
	if r.Data != nil {
		data, err := source.SanitizeTree(r.Data)
		if err != nil {
			return Result{Name: r.Name, Err: fmt.Errorf("collector %s: result could not be sanitized: %w", r.Name, err)}
		}
		r.Data = data
		// A NaN or Inf cannot be encoded as JSON and would take the whole report
		// down with it. Writing 0 instead would read as a measured value, so the
		// data is dropped and the check is reported as unverified, like a walk that
		// cannot finish.
		if path, bad := source.FirstNonFinite(r.Data); bad {
			nonFinite := fmt.Errorf("collector %s: result held a non-finite number at %s: not a measurement", r.Name, path)
			r.Data = nil
			if r.Err != nil {
				nonFinite = fmt.Errorf("%w; collector also returned: %w", nonFinite, r.Err)
			}
			r.Err = nonFinite
		}
	}
	if r.Err != nil {
		if msg := r.Err.Error(); source.SanitizeText(msg) != msg {
			r.Err = &sanitizedError{msg: source.SanitizeText(msg), err: r.Err}
		}
	}
	return r
}

// sanitizedError carries the cleaned text of an error while keeping the original
// in the chain, so errors.Is and errors.As (for example DeadlineExceeded) still work.
type sanitizedError struct {
	msg string
	err error
}

func (e *sanitizedError) Error() string { return e.msg }
func (e *sanitizedError) Unwrap() error { return e.err }
