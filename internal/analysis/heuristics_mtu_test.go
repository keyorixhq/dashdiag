package analysis

import (
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestCheckInterfaceMTU(t *testing.T) {
	net := models.NetworkInfo{Interfaces: []models.InterfaceInfo{
		{Name: "eth0", IP: "10.0.0.5", Up: true, MTU: 576},
		{Name: "eth1", IP: "10.0.1.5", Up: true, MTU: 1500},
		{Name: "eth2", IP: "10.0.2.5", Up: true, MTU: 0},    // unknown (old bundle)
		{Name: "eth3", IP: "10.0.3.5", Up: false, MTU: 576}, // down: not in use
		{Name: "eth4", IP: "", Up: true, MTU: 576},          // no address
	}}
	got := checkInterfaceMTU(net)
	if len(got) != 1 || got[0].Level != "WARN" || !strings.Contains(got[0].Message, "eth0 MTU is 576") {
		t.Fatalf("want exactly one WARN for eth0 MTU 576, got %+v", got)
	}
}
