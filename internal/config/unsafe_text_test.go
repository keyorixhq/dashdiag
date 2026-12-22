package config

import "testing"

func TestServiceConfig_RejectsUnsafeNameAndHost(t *testing.T) {
	good := ServiceConfig{Name: "db", Host: "db.internal", Port: 5432, Protocol: "tcp"}
	if err := good.validate(); err != nil {
		t.Fatalf("a plain service must validate: %v", err)
	}
	for _, bad := range []string{"a\x1b]0;T\x07b", "a\u202eb", "a\nb", "a\u009bb"} {
		n := good
		n.Name = bad
		if err := n.validate(); err == nil {
			t.Errorf("name %q was accepted", bad)
		}
		h := good
		h.Host = bad
		if err := h.validate(); err == nil {
			t.Errorf("host %q was accepted", bad)
		}
	}
}
