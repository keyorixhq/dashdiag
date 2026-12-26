package cmd

import (
	"strings"
	"testing"
)

func TestNvidiaNoDriverHint(t *testing.T) {
	cases := []struct {
		distro  string
		loaded  bool
		want    string
		notWant string
	}{
		{"ubuntu", false, "ubuntu-drivers install", "dnf"},
		{"debian", false, "apt-get install nvidia-driver", "dnf"},
		{"rocky", false, "dnf install akmod-nvidia", "apt-get"},
		{"arch", false, "proprietary NVIDIA driver", "apt-get"},
		// module loaded but unbound: the open-modules-vs-Pascal case seen on a P100
		{"ubuntu", true, "did not bind to this GPU", ""},
		{"ubuntu", true, "not supported by open kernel modules", ""},
	}
	for _, c := range cases {
		got := strings.Join(nvidiaNoDriverHint(c.distro, c.loaded), "\n")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s loaded=%v: missing %q in %q", c.distro, c.loaded, c.want, got)
		}
		if c.notWant != "" && strings.Contains(got, c.notWant) {
			t.Errorf("%s loaded=%v: unexpected %q in %q", c.distro, c.loaded, c.notWant, got)
		}
	}
	if strings.Contains(strings.Join(nvidiaNoDriverHint("ubuntu", false), "\n"), "did not bind") {
		t.Error("an unloaded module must not claim a failed bind")
	}
}

func TestAMDNoDriverHint(t *testing.T) {
	loaded := strings.Join(amdNoDriverHint(true), "\n")
	if !strings.Contains(loaded, "did not bind") || !strings.Contains(loaded, "dmesg | grep -i amdgpu") {
		t.Errorf("module loaded: want the did-not-bind hint, got:\n%s", loaded)
	}
	missing := strings.Join(amdNoDriverHint(false), "\n")
	if !strings.Contains(missing, "modprobe amdgpu") || !strings.Contains(missing, "amdgpu-dkms") {
		t.Errorf("module not loaded: want load and install hints, got:\n%s", missing)
	}
}
