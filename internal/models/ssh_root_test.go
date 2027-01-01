package models

import "testing"

// DD-NOISE-POSTURE-1: every PermitRootLogin / password-path combination and how
// it is judged. KeyOnly (WARN) only when dsd read a configuration that rules
// out a root password; everything else stays CRIT.
func TestSSHRootPasswordLogin(t *testing.T) {
	read := func(mode string) SecurityInfo {
		return SecurityInfo{SSHPermitRoot: true, SSHAuditSource: "sshd -T", SSHPermitRootMode: mode, SSHMatchScanned: true}
	}
	with := func(s SecurityInfo, f func(*SecurityInfo)) SecurityInfo { f(&s); return s }
	tests := []struct {
		name    string
		info    SecurityInfo
		keyOnly bool
	}{
		{"yes, password no, kbd no: key only", read("yes"), true},
		{"yes, password yes: password", with(read("yes"), func(s *SecurityInfo) { s.SSHPasswordAuth = true }), false},
		{"yes, kbd yes (PAM password): password", with(read("yes"), func(s *SecurityInfo) { s.SSHKbdInteractiveAuth = true }), false},
		{"yes, password yes, AuthenticationMethods publickey,password: key required", with(read("yes"), func(s *SecurityInfo) {
			s.SSHPasswordAuth, s.SSHAuthMethods = true, "publickey,password"
		}), true},
		{"yes, kbd yes, AuthenticationMethods publickey,keyboard-interactive publickey: key required", with(read("yes"), func(s *SecurityInfo) {
			s.SSHKbdInteractiveAuth, s.SSHAuthMethods = true, "publickey,keyboard-interactive publickey"
		}), true},
		{"yes, password yes, AuthenticationMethods with a list lacking publickey: password", with(read("yes"), func(s *SecurityInfo) {
			s.SSHPasswordAuth, s.SSHAuthMethods = true, "publickey password"
		}), false},
		{"yes, password yes, AuthenticationMethods any: password", with(read("yes"), func(s *SecurityInfo) {
			s.SSHPasswordAuth, s.SSHAuthMethods = true, "any"
		}), false},
		{"forced-commands-only: key only", with(read("forced-commands-only"), func(s *SecurityInfo) { s.SSHPasswordAuth = true }), true},
		{"unknown mode: not lowered", read("maybe"), false},
		{"mode not recorded: not lowered", read(""), false},
		{"sshd_config not scanned for Match: not lowered", with(read("yes"), func(s *SecurityInfo) { s.SSHMatchScanned = false }), false},
		{"Match block overrides auth: not lowered", with(read("yes"), func(s *SecurityInfo) { s.SSHMatchAuthOverride = true }), false},
		{"config unreadable: not lowered", with(read("yes"), func(s *SecurityInfo) { s.SSHConfigUnreadable = true }), false},
		{"no audit source: not lowered", with(read("yes"), func(s *SecurityInfo) { s.SSHAuditSource = "" }), false},
		{"file source, key only", with(read("yes"), func(s *SecurityInfo) { s.SSHAuditSource = "file" }), true},
		// PermitEmptyPasswords only matters with a password path open, which is
		// already CRIT; with both paths off no password (empty or not) is asked.
		{"yes, empty passwords allowed but no password path: key only", with(read("yes"), func(s *SecurityInfo) { s.SSHPermitEmptyPwd = true }), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.info.SSHRootPasswordLogin()
			if got.KeyOnly != tt.keyOnly {
				t.Errorf("KeyOnly = %v (%s), want %v", got.KeyOnly, got.Reason, tt.keyOnly)
			}
			if got.Reason == "" {
				t.Error("Reason is empty; the hint must name what the verdict rests on")
			}
		})
	}
}
