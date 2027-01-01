package models

import "strings"

// SSHRootLogin is what dsd could establish about root logging in over SSH
// when PermitRootLogin allows it (SecurityInfo.SSHPermitRoot).
type SSHRootLogin struct {
	// KeyOnly is true only when dsd read the configuration and found no way
	// for root to log in with a password. False also means "not verified".
	KeyOnly bool
	// Reason names the setting the verdict rests on, or what was not read.
	Reason string
}

// SSHRootPasswordLogin judges whether root can log in with a password. It
// lowers nothing it did not read: an unread or incomplete sshd configuration,
// a missing PermitRootLogin value, an sshd_config that was not scanned for
// Match blocks, or a Match block that touches root login or password auth all
// leave KeyOnly false.
//
//   - PermitRootLogin forced-commands-only: key-only by definition.
//   - PermitRootLogin yes: key-only when PasswordAuthentication and
//     KbdInteractiveAuthentication are both no (PAM can ask for a password
//     through keyboard-interactive), or when AuthenticationMethods demands
//     publickey in every list.
//   - Any other value: not key-only.
func (s SecurityInfo) SSHRootPasswordLogin() SSHRootLogin {
	switch {
	case s.SSHConfigUnreadable || (s.SSHAuditSource != "sshd -T" && s.SSHAuditSource != "file"):
		return SSHRootLogin{Reason: "the sshd configuration could not be read completely"}
	case s.SSHPermitRootMode == "":
		return SSHRootLogin{Reason: "the PermitRootLogin value was not recorded"}
	case !s.SSHMatchScanned:
		return SSHRootLogin{Reason: "sshd_config was not read, so a Match block that allows a root password cannot be ruled out"}
	case s.SSHMatchAuthOverride:
		return SSHRootLogin{Reason: "a Match block in sshd_config changes PermitRootLogin or password authentication"}
	case s.SSHPermitRootMode == "forced-commands-only":
		return SSHRootLogin{KeyOnly: true, Reason: "PermitRootLogin forced-commands-only: a key with a forced command only"}
	case s.SSHPermitRootMode != "yes":
		return SSHRootLogin{Reason: "PermitRootLogin " + s.SSHPermitRootMode}
	}
	var pw []string
	if s.SSHPasswordAuth {
		pw = append(pw, "PasswordAuthentication yes")
	}
	if s.SSHKbdInteractiveAuth {
		pw = append(pw, "KbdInteractiveAuthentication yes (PAM can ask for the password)")
	}
	switch {
	case len(pw) == 0:
		return SSHRootLogin{KeyOnly: true, Reason: "PasswordAuthentication no and KbdInteractiveAuthentication no"}
	case authMethodsRequireKey(s.SSHAuthMethods):
		return SSHRootLogin{KeyOnly: true, Reason: "AuthenticationMethods requires publickey in every list"}
	}
	return SSHRootLogin{Reason: strings.Join(pw, ", ")}
}

// authMethodsRequireKey reports whether every AuthenticationMethods list
// contains publickey ("publickey,password publickey,keyboard-interactive").
// "any" or an empty value requires nothing.
func authMethodsRequireKey(v string) bool {
	lists := strings.Fields(v)
	if len(lists) == 0 || (len(lists) == 1 && strings.EqualFold(lists[0], "any")) {
		return false
	}
	for _, l := range lists {
		key := false
		for _, m := range strings.Split(l, ",") {
			if strings.EqualFold(m, "publickey") {
				key = true
			}
		}
		if !key {
			return false
		}
	}
	return true
}
