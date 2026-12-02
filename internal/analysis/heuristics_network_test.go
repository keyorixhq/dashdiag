package analysis

import (
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

func TestNetUpWithoutAddress(t *testing.T) {
	up := models.InterfaceInfo{Name: "eth0", Up: true}
	cases := []struct {
		name string
		in   models.NetworkInfo
		want int
	}{
		{"link-local only", models.NetworkInfo{Interfaces: []models.InterfaceInfo{up}}, 1},
		{"has an address", models.NetworkInfo{Interfaces: []models.InterfaceInfo{{Name: "eth0", Up: true, IP: "10.0.0.2"}}}, 0},
		{"has a primary", models.NetworkInfo{PrimaryInterface: "eth0", Interfaces: []models.InterfaceInfo{up}}, 0},
		{"nothing up", models.NetworkInfo{Interfaces: []models.InterfaceInfo{{Name: "eth0"}}}, 0},
		{"no interfaces (network none)", models.NetworkInfo{}, 0},
		{"unreadable list", models.NetworkInfo{InterfacesUnreadable: true, Interfaces: []models.InterfaceInfo{up}}, 0},
		{"one addressed, one bare", models.NetworkInfo{Interfaces: []models.InterfaceInfo{up, {Name: "eth1", Up: true, IP: "10.0.0.3"}}}, 0},
	}
	for _, c := range cases {
		if got := len(NetUpWithoutAddress(c.in)); got != c.want {
			t.Errorf("%s: got %d names, want %d", c.name, got, c.want)
		}
	}
}
