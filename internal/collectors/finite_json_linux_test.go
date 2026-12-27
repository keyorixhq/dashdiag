//go:build linux

package collectors

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// A non-finite number from a parser fails the whole JSON report, so each parser
// rejects it itself. The runner guard (internal/runner) is the backstop.

func TestParseLoadAvgRejectsNonFinite(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"nan 0.1 0.1", "0.1 inf 0.1", "0.1 0.1 -inf", "NaN NaN NaN", "+Inf 0 0"} {
		if l1, l5, l15, err := parseLoadAvg(strings.NewReader(in + " 1/2 3\n")); err == nil {
			t.Errorf("%q: got %v %v %v, want an error", in, l1, l5, l15)
		}
	}
	l1, l5, l15, err := parseLoadAvg(strings.NewReader("0.52 0.43 0.32 3/412 8932\n"))
	if err != nil || l1 != 0.52 || l5 != 0.43 || l15 != 0.32 {
		t.Errorf("normal line: got %v %v %v %v", l1, l5, l15, err)
	}
}

func TestParseIPMISDRSkipsNonFinite(t *testing.T) {
	t.Parallel()
	out := "CPU Temp | nan degrees C | ok\n" +
		"Inlet | inf degrees C | ok\n" +
		"Exhaust | -inf degrees C | ok\n" +
		"Cold | -5 degrees C | ok\n" +
		"Fan1 | 3000 RPM | ok\n"
	got := parseIPMISDR(out)
	if len(got) != 2 || got[0].Name != "Cold" || got[0].Value != -5 || got[1].Name != "Fan1" || got[1].Value != 3000 {
		t.Fatalf("got %+v, want only Cold (-5) and Fan1 (3000)", got)
	}
}

func TestThermalIgnoresNonFiniteReading(t *testing.T) {
	for _, bad := range []string{"inf", "-inf", "nan"} {
		t.Run("hwmon "+bad, func(t *testing.T) {
			withFixtureSource(t, func(b *source.Bundle) {
				b.PutGlob("/sys/class/hwmon/hwmon*", []string{"/sys/class/hwmon/hwmon0"})
				b.PutFile("/sys/class/hwmon/hwmon0/name", []byte("k10temp\n"))
				b.PutGlob("/sys/class/hwmon/hwmon0/temp*_input", []string{
					"/sys/class/hwmon/hwmon0/temp1_input",
					"/sys/class/hwmon/hwmon0/temp2_input",
				})
				b.PutFile("/sys/class/hwmon/hwmon0/temp1_input", []byte(bad+"\n"))
				b.PutFile("/sys/class/hwmon/hwmon0/temp2_input", []byte("40000\n"))
				b.PutFile("/sys/class/hwmon/hwmon0/temp2_label", []byte("Tctl\n"))
			})
			raw, err := NewThermalCollector().Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			info := raw.(*models.ThermalInfo)
			if path, bad := source.FirstNonFinite(info); bad {
				t.Fatalf("non-finite number at %s: %+v", path, info)
			}
			if info.CPUTempC != 40 {
				t.Errorf("CPUTempC = %v, want 40 (the readable sensor)", info.CPUTempC)
			}
			if !info.SensorUnreadable && info.CPUTempC == 0 {
				t.Error("an unreadable sensor must not read as a measured 0")
			}
		})
		t.Run("zone "+bad, func(t *testing.T) {
			withFixtureSource(t, func(b *source.Bundle) {
				b.PutGlob("/sys/class/thermal/thermal_zone*/temp", []string{"/sys/class/thermal/thermal_zone0/temp"})
				b.PutFile("/sys/class/thermal/thermal_zone0/temp", []byte(bad+"\n"))
			})
			raw, err := NewThermalCollector().Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if info, ok := raw.(*models.ThermalInfo); ok && info != nil {
				if path, bad := source.FirstNonFinite(info); bad {
					t.Fatalf("non-finite number at %s: %+v", path, info)
				}
			}
		})
	}
}

// Parsers whose value lands in a JSON field: a non-finite number is not stored,
// and a normal one is stored as before.
func TestParsersDropNonFiniteNumbers(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"nan", "inf", "-inf", "+Inf"} {
		if ci := parseProcCPUInfo("processor\t: 0\ncpu MHz\t\t: " + bad + "\n"); ci.freqMHz != 0 {
			t.Errorf("cpu MHz %q stored as %v", bad, ci.freqMHz)
		}
		psi, _ := readPSIString("some avg10=" + bad + " avg60=1.50 avg300=0.00 total=5\n")
		if len(psi) == 1 && (psi[0].Avg10 != 0) {
			t.Errorf("PSI avg10 %q stored as %v", bad, psi[0].Avg10)
		}
		pg := &models.PostgresInfo{}
		parsePostgresRow("14.1|100|3|0|t|"+bad+"|f", pg)
		if pg.ReplayLagSec != 0 {
			t.Errorf("replay lag %q stored as %v", bad, pg.ReplayLagSec)
		}
		if ms, _, _ := parseSysPingOutput("1 packets transmitted, 1 received, 0% packet loss\nrtt min/avg/max/mdev = 0.5/" + bad + "/0.8/0.1 ms\n"); ms != 0 && ms != -1 {
			t.Errorf("ping RTT %q stored as %v", bad, ms)
		}
	}
	if ci := parseProcCPUInfo("processor\t: 0\ncpu MHz\t\t: 2100.5\n"); ci.freqMHz != 2100.5 {
		t.Errorf("cpu MHz = %v, want 2100.5", ci.freqMHz)
	}
	pg := &models.PostgresInfo{}
	parsePostgresRow("14.1|100|3|0|t|12.5|f", pg)
	if pg.ReplayLagSec != 12.5 {
		t.Errorf("replay lag = %v, want 12.5", pg.ReplayLagSec)
	}
}

func TestParseDmesgMonotonicLineRejectsNonFiniteOffset(t *testing.T) {
	t.Parallel()
	boot := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, off := range []string{"nan", "inf", "-inf", "1e300", "1e999"} {
		if ev := parseDmesgMonotonicLine("["+off+"] Out of memory: Kill process 1 (x)", time.Time{}, boot); ev != nil {
			t.Errorf("offset %q gave an event %+v", off, ev)
		}
	}
	if ev := parseDmesgMonotonicLine("[   12.5] Out of memory: Kill process 1 (x)", time.Time{}, boot); ev == nil {
		t.Error("a normal offset must still give an event")
	}
}
