//go:build linux

package collectors

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

type VLANCollector struct{}

func NewVLANCollector() *VLANCollector          { return &VLANCollector{} }
func (c *VLANCollector) Name() string           { return "VLAN" }
func (c *VLANCollector) Timeout() time.Duration { return 3 * time.Second }

func (c *VLANCollector) Collect(_ context.Context) (interface{}, error) {
	info := &models.VLANInfo{}

	// /proc/net/vlan/config lists all VLAN interfaces
	data, err := readFile("/proc/net/vlan/config")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil //nolint:nilerr // 8021q not loaded / no VLANs: gate off, no phantom row
		}
		// Present but unreadable (permission, I/O error, replay gap): the VLAN
		// check could not be performed, which must not read as "no VLANs".
		return nil, fmt.Errorf("read /proc/net/vlan/config: %w", err)
	}

	for _, v := range parseVLANConfig(string(data)) {
		iface, err := net.InterfaceByName(v.Name)
		v.Up = err == nil && iface.Flags&net.FlagUp != 0
		info.Interfaces = append(info.Interfaces, v)
	}
	if len(info.Interfaces) == 0 {
		return nil, nil // config present but no VLAN interfaces — absent
	}
	return info, nil
}

// IsVLANPresent returns true when the VLAN config file may exist. Only a missing
// file (or a path the capture never recorded) means "no VLANs"; a stat that fails
// for another reason leaves the check on, so Collect reports that it could not read
// the config instead of the section silently disappearing.
func IsVLANPresent() bool {
	_, err := statFile("/proc/net/vlan/config")
	if err == nil {
		return true
	}
	return !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, source.ErrNotRecorded)
}

// isVLANHeaderLine reports whether line is one of the non-data lines of
// /proc/net/vlan/config ("VLAN Dev name | VLAN ID", "Name-Type: ...", a rule of
// dashes). A prefix test on "Name" would drop an interface called Name5. A
// column header is told from data by its second column: a data row carries a
// numeric id there, a header reads "VLAN ID".
func isVLANHeaderLine(line string) bool {
	if cols := strings.Split(line, "|"); len(cols) >= 2 && strings.TrimSpace(cols[1]) == "VLAN ID" {
		return true
	}
	return strings.HasPrefix(line, "Name-Type:") ||
		strings.HasPrefix(line, "VLAN Dev name") ||
		(strings.TrimSpace(line) != "" && strings.Trim(line, "-+| \t") == "")
}

func parseVLANConfig(content string) []models.VLANInterface {
	var result []models.VLANInterface
	// strings.Split, not bufio.Scanner: a Scanner stops silently at a line over
	// 64 KiB, which would read as "no more VLANs".
	for _, line := range strings.Split(content, "\n") {
		if isVLANHeaderLine(line) {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 3 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		vlanID, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
		parent := strings.TrimSpace(parts[2])
		result = append(result, models.VLANInterface{Name: name, VLANID: vlanID, Parent: parent})
	}
	return result
}
