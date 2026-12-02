package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestTCPRetransLevel(t *testing.T) {
	t.Parallel()
	cases := []struct {
		out, re int64
		want    string
	}{
		{100000, 500, ""},      // 0.5%
		{100000, 2000, "WARN"}, // 2%
		{100000, 12000, "CRIT"},
		{100, 90, ""}, // too few segments to judge
		{100000, 0, ""},
	}
	for _, c := range cases {
		if got := TCPRetransLevel(c.out, c.re); got != c.want {
			t.Errorf("TCPRetransLevel(%d,%d) = %q, want %q", c.out, c.re, got, c.want)
		}
	}
	ins := tcpRetransInsight(models.NetworkInfo{TCPOutSegs: 100000, TCPRetransSegs: 8000})
	if len(ins) != 1 || ins[0].Level != "WARN" {
		t.Errorf("8%% retransmits should be one WARN insight, got %+v", ins)
	}
}
