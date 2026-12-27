package fleet

import (
	"net/netip"
	"strings"
	"testing"
)

// FuzzGap2FleetHost: an accepted host is one ssh/scp destination and nothing else.
func FuzzGap2FleetHost(f *testing.F) {
	for _, s := range []string{"web1", "root@web1.example.com", "[2001:db8::1]", "u@[fe80::1%eth0]", "-oProxyCommand=x", "a:/tmp/x", "10.0.0.1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, h string) {
		if ValidateHost(h) != nil {
			return
		}
		if h == "" || h[0] == '-' || strings.ContainsAny(h, " \t\r\n\x00/\\'\"`$;&|<>(){}*?!~#=,") {
			t.Fatalf("accepted unsafe host %q", h)
		}
		for _, r := range h {
			if r < 0x21 || r > 0x7e {
				t.Fatalf("accepted non-printable or non-ASCII host %q", h)
			}
		}
		if strings.Count(h, "@") > 1 {
			t.Fatalf("accepted two @ in %q", h)
		}
		addr := h[strings.IndexByte(h, '@')+1:]
		if addr == "" || addr[0] == '-' {
			t.Fatalf("accepted address %q", addr)
		}
		if strings.Contains(addr, ":") {
			if addr[0] != '[' || addr[len(addr)-1] != ']' {
				t.Fatalf("colon outside brackets in %q", h)
			}
			ip, err := netip.ParseAddr(addr[1 : len(addr)-1])
			if err != nil || !ip.Is6() {
				t.Fatalf("bracketed text is not IPv6 in %q: %v", h, err)
			}
			// the zone is part of the ssh destination: letters, digits and . _ - only
			for _, r := range ip.Zone() {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
					t.Fatalf("accepted IPv6 zone character %q in %q", r, h)
				}
			}
		}
	})
}
