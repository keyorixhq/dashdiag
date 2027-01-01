//go:build linux

package collectors

import (
	"context"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// DD-NOISE-POSTURE-1: keyboard-interactive asks for the password through PAM,
// so PasswordAuthentication no alone does not make the host key-only.
func TestAuthCollectorKbdInteractiveIsPasswordAuth(t *testing.T) {
	for _, tt := range []struct {
		name string
		kbd  string
		want bool
	}{
		{"kbd yes", "yes", true},
		{"kbd no", "no", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			withCombinedFixture(t, nil, nil, func(b *source.Bundle) {
				b.PutCmd("pgrep", []string{"-x", "sshd"}, "1234\n", 0)
				b.PutCmd("journalctl", []string{"_COMM=sshd", "--since", "24 hours ago", "--no-pager", "-o", "cat"}, "", 0)
				b.PutCmd("sshd", []string{"-T"}, "passwordauthentication no\nkbdinteractiveauthentication "+tt.kbd+"\npermitrootlogin yes\n", 0)
			})
			res, err := NewAuthCollector().Collect(context.Background())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := res.(*models.AuthInfo).PasswordAuthEnabled; got != tt.want {
				t.Errorf("PasswordAuthEnabled = %v, want %v", got, tt.want)
			}
		})
	}
}
