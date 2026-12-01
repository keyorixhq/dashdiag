//go:build linux

package collectors

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func TestParseTCPSegments(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/proc/net/snmp", []byte(
			"Ip: Forwarding DefaultTTL\nIp: 1 64\n"+
				"Tcp: RtoAlgorithm ActiveOpens OutSegs RetransSegs OutRsts\n"+
				"Tcp: 1 10 100000 8000 3\n"))
	})
	info := &models.NetworkInfo{}
	parseTCPSegments(info)
	if info.TCPOutSegs != 100000 || info.TCPRetransSegs != 8000 {
		t.Errorf("got out=%d retrans=%d, want 100000/8000", info.TCPOutSegs, info.TCPRetransSegs)
	}
}

func TestParseTCPSegments_Missing(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {})
	info := &models.NetworkInfo{}
	parseTCPSegments(info)
	if info.TCPOutSegs != 0 || info.TCPRetransSegs != 0 {
		t.Errorf("missing /proc/net/snmp must leave zeros, got %+v", info)
	}
}
