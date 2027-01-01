//go:build linux

package collectors

import (
	"context"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// sshdTRootYesKeyOnly is `sshd -T` for PermitRootLogin yes with both password
// paths off: root can only log in with a key.
const sshdTRootYesKeyOnly = `permitrootlogin yes
passwordauthentication no
kbdinteractiveauthentication no
authenticationmethods any
pubkeyauthentication yes
`

// DD-NOISE-POSTURE-1: after an sshd -T read the collector scans sshd_config
// for Match blocks (sshd -T shows only the global policy), and records the
// PermitRootLogin mode, keyboard-interactive and AuthenticationMethods that the
// root-login verdict needs.
func TestParseSSHConfigMatchScanAfterSSHDT(t *testing.T) {
	tests := []struct {
		name         string
		seed         func(b *source.Bundle)
		wantScanned  bool
		wantOverride bool
	}{
		{
			name: "sshd_config read, no Match: scanned, no override",
			seed: func(b *source.Bundle) {
				b.PutFile("/etc/ssh/sshd_config", []byte("PermitRootLogin yes\nPasswordAuthentication no\n"))
				b.PutGlob("/etc/ssh/sshd_config.d/*.conf", nil)
				b.PutGlob("/etc/ssh/sshd_config.d/*.cfg", nil)
				b.PutDir("/etc/ssh/sshd_config.d", nil)
			},
			wantScanned: true,
		},
		{
			name: "Match block re-enabling passwords: override",
			seed: func(b *source.Bundle) {
				b.PutFile("/etc/ssh/sshd_config", []byte("PermitRootLogin yes\nPasswordAuthentication no\nMatch Address 10.0.0.0/8\n    PasswordAuthentication yes\n"))
				b.PutGlob("/etc/ssh/sshd_config.d/*.conf", nil)
				b.PutGlob("/etc/ssh/sshd_config.d/*.cfg", nil)
				b.PutDir("/etc/ssh/sshd_config.d", nil)
			},
			wantScanned: true, wantOverride: true,
		},
		{
			name: "Match block in an Included drop-in: override",
			seed: func(b *source.Bundle) {
				b.PutFile("/etc/ssh/sshd_config", []byte("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"))
				b.PutGlob("/etc/ssh/sshd_config.d/*.conf", []string{"/etc/ssh/sshd_config.d/50-x.conf"})
				b.PutFile("/etc/ssh/sshd_config.d/50-x.conf", []byte("Match User root\n    AuthenticationMethods password\n"))
			},
			wantScanned: true, wantOverride: true,
		},
		{
			name: "Match block not touching auth: no override",
			seed: func(b *source.Bundle) {
				b.PutFile("/etc/ssh/sshd_config", []byte("Match User sftp\n    ForceCommand internal-sftp\n    X11Forwarding no\n"))
				b.PutGlob("/etc/ssh/sshd_config.d/*.conf", nil)
				b.PutGlob("/etc/ssh/sshd_config.d/*.cfg", nil)
				b.PutDir("/etc/ssh/sshd_config.d", nil)
			},
			wantScanned: true,
		},
		{
			name: "old bundle without sshd_config: not scanned",
			seed: func(b *source.Bundle) {},
		},
		{
			name: "drop-in glob not recorded: not scanned",
			seed: func(b *source.Bundle) {
				b.PutFile("/etc/ssh/sshd_config", []byte("PermitRootLogin yes\n"))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := source.NewBundle()
			b.PutCmd("sshd", []string{"-T"}, sshdTRootYesKeyOnly, 0)
			tt.seed(b)
			rp := source.NewReplay(b)
			prev := SetSource(rp)
			t.Cleanup(func() { SetSource(prev) })

			var info models.SecurityInfo
			parseSSHConfig(context.Background(), &info)
			if info.SSHAuditSource != "sshd -T" {
				t.Fatalf("SSHAuditSource = %q, want sshd -T", info.SSHAuditSource)
			}
			if info.SSHPermitRootMode != "yes" || info.SSHKbdInteractiveAuth || info.SSHAuthMethods != "any" {
				t.Errorf("mode=%q kbd=%v methods=%q, want yes/false/any", info.SSHPermitRootMode, info.SSHKbdInteractiveAuth, info.SSHAuthMethods)
			}
			if info.SSHMatchScanned != tt.wantScanned || info.SSHMatchAuthOverride != tt.wantOverride {
				t.Errorf("scanned=%v override=%v, want %v/%v", info.SSHMatchScanned, info.SSHMatchAuthOverride, tt.wantScanned, tt.wantOverride)
			}
			// The scan is a probe: a bundle that never recorded sshd_config must not
			// mark the security collector "not recorded".
			if g := rp.Gaps(); g != 0 {
				t.Errorf("replay gaps = %d, want 0", g)
			}
		})
	}
}

// Older sshd -T prints challengeresponseauthentication next to (or instead of)
// kbdinteractiveauthentication; either one "yes" enables keyboard-interactive,
// and when neither is printed the compiled default (yes) stays.
func TestParseSSHKbdInteractiveAliases(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want bool
	}{
		{"kbd no", "permitrootlogin yes\nkbdinteractiveauthentication no\n", false},
		{"kbd yes", "permitrootlogin yes\nkbdinteractiveauthentication yes\n", true},
		{"challenge yes, kbd no", "challengeresponseauthentication yes\nkbdinteractiveauthentication no\n", true},
		{"kbd no, challenge yes", "kbdinteractiveauthentication no\nchallengeresponseauthentication yes\n", true},
		{"challenge no only", "challengeresponseauthentication no\n", false},
		{"neither printed keeps default", "permitrootlogin yes\n", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := source.NewBundle()
			b.PutCmd("sshd", []string{"-T"}, tt.out, 0)
			prev := SetSource(source.NewReplay(b))
			t.Cleanup(func() { SetSource(prev) })
			var info models.SecurityInfo
			parseSSHConfig(context.Background(), &info)
			if info.SSHKbdInteractiveAuth != tt.want {
				t.Errorf("SSHKbdInteractiveAuth = %v, want %v", info.SSHKbdInteractiveAuth, tt.want)
			}
		})
	}
}

// The file fallback (no sshd -T) records Match overrides from the same walk.
func TestParseSSHConfigFileFallbackMatch(t *testing.T) {
	b := source.NewBundle()
	b.PutFile("/etc/ssh/sshd_config", []byte("PermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch Group admins\n    PermitRootLogin yes\n"))
	b.PutGlob("/etc/ssh/sshd_config.d/*.conf", nil)
	b.PutGlob("/etc/ssh/sshd_config.d/*.cfg", nil)
	prev := SetSource(source.NewReplay(b))
	t.Cleanup(func() { SetSource(prev) })
	var info models.SecurityInfo
	parseSSHConfig(context.Background(), &info)
	if info.SSHAuditSource != "file" || !info.SSHMatchScanned || !info.SSHMatchAuthOverride {
		t.Errorf("source=%q scanned=%v override=%v, want file/true/true", info.SSHAuditSource, info.SSHMatchScanned, info.SSHMatchAuthOverride)
	}
}
