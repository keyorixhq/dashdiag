//go:build linux

package collectors

import "testing"

func TestOtherCloudProvider(t *testing.T) {
	t.Parallel()
	cases := []struct{ sys, board, want string }{
		{"Scaleway", "", "scaleway"},
		{"Hetzner", "", "hetzner"},
		{"DigitalOcean", "", "digitalocean"},
		{"Vultr", "", "vultr"},
		{"OVH", "", "ovh"},
		{"Dell Inc.", "Dell Inc.", ""}, // bare-metal chassis vendor: not a VPS cloud
		{"QEMU", "", ""},               // generic KVM: unknown provider
		{"", "", ""},
	}
	for _, c := range cases {
		if got := otherCloudProvider(c.sys, c.board); got != c.want {
			t.Errorf("otherCloudProvider(%q,%q) = %q, want %q", c.sys, c.board, got, c.want)
		}
	}
}
