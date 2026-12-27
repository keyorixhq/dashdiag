//go:build linux

package collectors

import (
	"context"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// psuStatusRe matches the per-supply status sensor names real servers emit, e.g.
// Dell/Supermicro "PS1 Status" / "PS2 Status" (the literal "ps<digit>" form that the
// old "psu"/"power supply" substring check missed, so PSU failures went unreported).
// The leading word boundary keeps it from matching "ups1" etc.
var psuStatusRe = regexp.MustCompile(`\bps\d`)

// isPSUSensor reports whether a (lowercased) IPMI sensor name names a power supply.
func isPSUSensor(name string) bool {
	return strings.Contains(name, "psu") ||
		strings.Contains(name, "power supply") ||
		psuStatusRe.MatchString(name)
}

// IPMICollector reads BMC sensor data via ipmitool or the ipmi_si kernel driver.
// Falls back gracefully when IPMI is unavailable.
type IPMICollector struct{}

func NewIPMICollector() *IPMICollector          { return &IPMICollector{} }
func (c *IPMICollector) Name() string           { return "IPMI" }
func (c *IPMICollector) Timeout() time.Duration { return 8 * time.Second }

func (c *IPMICollector) Collect(ctx context.Context) (interface{}, error) {
	info := &models.IPMIInfo{}

	// Detect IPMI availability: kernel driver device or ipmitool in PATH.
	// Uses the in-process lookPath helper (hasCmd), not an external `which`
	// invocation — minimal/slim container images and some embedded distros
	// omit the standalone `which` utility (busybox variants without the which
	// applet, distroless, etc.), which previously made this probe report
	// "ipmitool not found" even when it was genuinely installed, silently
	// disabling the whole IPMI/BMC health check.
	if !fileExists("/dev/ipmi0") && !hasCmd("ipmitool") {
		return info, nil // no IPMI — skip silently
	}

	// Try ipmitool sdr — most portable across vendor implementations
	out, err := runCmd(ctx, "ipmitool", "sdr", "list", "full")
	if err != nil {
		// Try without "list full" (older ipmitool versions)
		out, err = runCmd(ctx, "ipmitool", "sdr")
		if err != nil {
			// In-band IPMI reads the 0600 root:root BMC device — a non-root failure
			// is expected, not evidence of a real IPMI/sensor problem. Without this
			// check, a non-root `dsd health` WARNed on every physical server with a
			// perfectly healthy BMC (root/non-root divergence).
			if geteuid() != 0 {
				info.NeedsRoot = true
				return info, nil
			}
			info.Status = "error"
			info.StatusReason = "ipmitool available but sdr read failed — check IPMI access"
			return info, nil
		}
	}

	info.Available = true
	info.Sensors = parseIPMISDR(out)

	for _, s := range info.Sensors {
		name := strings.ToLower(s.Name)
		switch {
		case isPSUSensor(name) &&
			(s.Status == "cr" || s.Status == "nr" || s.Status == "nc"):
			info.PSUFailed++
		case strings.Contains(name, "fan") &&
			(s.Status == "cr" || s.Status == "nr" || s.Status == "nc"):
			info.FanFailed++
		case strings.Contains(name, "temp") &&
			(s.Status == "cr" || s.Status == "nr"):
			info.TempCritical++
		}
	}
	return info, nil
}

// IsIPMIPresent returns true when IPMI hardware is accessible.
func IsIPMIPresent() bool {
	if fileExists("/dev/ipmi0") {
		return true
	}
	// Also check /dev/ipmi/0 (some distros)
	if fileExists("/dev/ipmi/0") {
		return true
	}
	return false
}

// parseIPMISDR parses `ipmitool sdr` output.
// Format: "Sensor Name     | Value     | Status"
func parseIPMISDR(out string) []models.IPMISensor {
	var sensors []models.IPMISensor
	scanner := newLineReader(out)
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.Split(line, "|")
		if len(parts) < 3 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		rawVal := strings.TrimSpace(parts[1])
		status := strings.TrimSpace(parts[2])
		if name == "" || rawVal == "no reading" || rawVal == "disabled" {
			continue
		}

		sensor := models.IPMISensor{
			Name:   name,
			Status: normaliseIPMIStatus(status),
		}

		// Parse "X.XX Volts", "XX degrees C", etc.
		fields := strings.Fields(rawVal)
		if len(fields) >= 1 {
			if v, err := strconv.ParseFloat(fields[0], 64); err == nil {
				// "nan" and "inf" parse without error. Such a sensor was not read:
				// skip it like "no reading" instead of reporting 0, and keep NaN out
				// of the JSON report. Negative values are real (a temperature below 0).
				if math.IsNaN(v) || math.IsInf(v, 0) {
					continue
				}
				sensor.Value = v
			}
			if len(fields) >= 2 {
				sensor.Unit = fields[1]
			}
		}
		sensors = append(sensors, sensor)
	}
	return sensors
}

// normaliseIPMIStatus maps ipmitool status strings to short codes.
func normaliseIPMIStatus(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch {
	case s == "ok":
		return "ok"
	case strings.Contains(s, "non-critical") || s == "nc":
		return "nc"
	case strings.Contains(s, "critical") || s == "cr":
		return "cr"
	case strings.Contains(s, "non-recoverable") || s == "nr":
		return "nr"
	case s == "ns", s == "na", s == "n/a":
		return "na"
	default:
		return s
	}
}
