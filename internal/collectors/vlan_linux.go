//go:build linux

package collectors

import (
	"bufio"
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

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		// Format: "eth0.100      | 100 | eth0"
		if strings.HasPrefix(line, "Name") || strings.HasPrefix(line, "---") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 3 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		vlanIDStr := strings.TrimSpace(parts[1])
		parent := strings.TrimSpace(parts[2])
		vlanID, _ := strconv.Atoi(vlanIDStr)

		iface, err := net.InterfaceByName(name)
		up := err == nil && iface.Flags&net.FlagUp != 0

		info.Interfaces = append(info.Interfaces, models.VLANInterface{
			Name:   name,
			Parent: parent,
			VLANID: vlanID,
			Up:     up,
		})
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

func parseVLANConfig(content string) []models.VLANInterface {
	var result []models.VLANInterface
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "Name") || strings.HasPrefix(line, "---") {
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
