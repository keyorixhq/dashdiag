//go:build linux

package collectors

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// smartFuzzDrive is the small drive-state model rendered to both
// `smartctl --json=c -a` JSON and `smartctl -H` + `smartctl -A` text.
type smartFuzzDrive struct {
	passed        bool
	sas           bool // SAS-style health line ("SMART Health Status: OK") instead of the ATA line
	reallocated   int64
	pending       int64
	uncorrectable int64
	tempC         int
	powerOnHours  int64
	packedTemp    bool // render attr 194 as "43 (Min/Max 20/60)" (real smartctl text for packed raw)
	hoursSuffix   bool // render attr 9 as "39481h+12m+3.5s" (real smartctl text for some vendors)
}

func smartFuzzDriveFromBytes(raw []byte) smartFuzzDrive {
	u := func(i int) int64 {
		if i < len(raw) {
			return int64(raw[i])
		}
		return 0
	}
	flags := u(0)
	d := smartFuzzDrive{
		passed:       flags&1 != 0,
		sas:          flags&2 != 0,
		packedTemp:   flags&4 != 0,
		hoursSuffix:  flags&8 != 0,
		tempC:        int(1 + u(4)%120), // 1..120: plausible °C, never the 0 "not reported" sentinel
		powerOnHours: u(5) * 173,        // 0..~44k, crosses the 43800 INFO gate
	}
	// Counters: one byte is a magnitude selector so seeds reach 0, small, and large.
	scale := func(b int64) int64 {
		switch b % 4 {
		case 0:
			return 0
		case 1:
			return b
		case 2:
			return b * 1000
		}
		return b << 16
	}
	d.reallocated, d.pending, d.uncorrectable = scale(u(1)), scale(u(2)), scale(u(3))
	return d
}

// renderSmartctlHealthText renders `smartctl -H` (banner included, as printed).
func renderSmartctlHealthText(d smartFuzzDrive) string {
	var b strings.Builder
	b.WriteString("smartctl 7.3 2022-02-28 r5338 [x86_64-linux-6.1.0] (local build)\n")
	b.WriteString("Copyright (C) 2002-22, Bruce Allen, Christian Franke, www.smartmontools.org\n\n")
	b.WriteString("=== START OF READ SMART DATA SECTION ===\n")
	switch {
	case d.sas && d.passed:
		b.WriteString("SMART Health Status: OK\n")
	case d.sas:
		b.WriteString("SMART Health Status: HARDWARE IMPENDING FAILURE GENERAL HARD DRIVE FAILURE [asc=5d, ascq=10]\n")
	case d.passed:
		b.WriteString("SMART overall-health self-assessment test result: PASSED\n")
	default:
		b.WriteString("SMART overall-health self-assessment test result: FAILED!\nDrive failure expected in less than 24 hours. SAVE ALL DATA.\n")
	}
	return b.String()
}

// renderSmartctlAttrsText renders the `smartctl -A` ATA attribute table. SAS
// drives have no such table (their counters come from the error-counter log):
// `smartctl -A` prints only the temperature lines, see the allowlist in the fuzz doc.
func renderSmartctlAttrsText(d smartFuzzDrive) string {
	var b strings.Builder
	b.WriteString("smartctl 7.3 2022-02-28 r5338 [x86_64-linux-6.1.0] (local build)\n\n")
	b.WriteString("=== START OF READ SMART DATA SECTION ===\n")
	if d.sas {
		fmt.Fprintf(&b, "Current Drive Temperature:     %d C\nDrive Trip Temperature:        65 C\n", d.tempC)
		return b.String()
	}
	b.WriteString("SMART Attributes Data Structure revision number: 16\n")
	b.WriteString("Vendor Specific SMART Attributes with Thresholds:\n")
	b.WriteString("ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE\n")
	row := func(id int, name, typ, raw string) {
		fmt.Fprintf(&b, "%3d %-23s 0x0033   100   100   010    %-9s Always       -       %s\n", id, name, typ, raw)
	}
	row(1, "Raw_Read_Error_Rate", "Pre-fail", "0")
	row(5, "Reallocated_Sector_Ct", "Pre-fail", fmt.Sprint(d.reallocated))
	hours := fmt.Sprint(d.powerOnHours)
	if d.hoursSuffix {
		hours += "h+12m+3.5s"
	}
	row(9, "Power_On_Hours", "Old_age", hours)
	row(12, "Power_Cycle_Count", "Old_age", "812")
	temp := fmt.Sprint(d.tempC)
	if d.packedTemp {
		temp += " (Min/Max 20/60)"
	}
	row(194, "Temperature_Celsius", "Old_age", temp)
	row(197, "Current_Pending_Sector", "Old_age", fmt.Sprint(d.pending))
	row(198, "Offline_Uncorrectable", "Old_age", fmt.Sprint(d.uncorrectable))
	return b.String()
}

// renderSmartctlJSON renders `smartctl --json=c -a`, modelled on the real shape
// independently of applySATASmartJSON's anonymous struct (extra keys ignored).
func renderSmartctlJSON(d smartFuzzDrive) string {
	type raw struct {
		Value  int64  `json:"value"`
		String string `json:"string"`
	}
	type attr struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
		Raw  raw    `json:"raw"`
	}
	attrs := []attr{
		{1, "Raw_Read_Error_Rate", raw{0, "0"}},
		{5, "Reallocated_Sector_Ct", raw{d.reallocated, fmt.Sprint(d.reallocated)}},
		{9, "Power_On_Hours", raw{d.powerOnHours, fmt.Sprint(d.powerOnHours)}},
		{12, "Power_Cycle_Count", raw{812, "812"}},
		{194, "Temperature_Celsius", raw{int64(d.tempC), fmt.Sprint(d.tempC)}},
		{197, "Current_Pending_Sector", raw{d.pending, fmt.Sprint(d.pending)}},
		{198, "Offline_Uncorrectable", raw{d.uncorrectable, fmt.Sprint(d.uncorrectable)}},
	}
	doc := map[string]any{
		"json_format_version": []int{1, 0},
		"smartctl":            map[string]any{"version": []int{7, 3}, "exit_status": 0},
		"model_name":          "FUZZ SSD 1TB",
		"smart_status":        map[string]any{"passed": d.passed},
		"temperature":         map[string]any{"current": d.tempC},
		"power_on_time":       map[string]any{"hours": d.powerOnHours},
	}
	// SAS JSON has no ata_smart_attributes: counters live in the error-counter
	// log (scsi_error_counter_log), which no dashdiag parser reads.
	if !d.sas {
		doc["ata_smart_attributes"] = map[string]any{"revision": 16, "table": attrs}
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

// FuzzSmartctlJSONTextDifferential (DD-JSONTEXT-DIFF-2) renders one drive state
// to `smartctl --json=c -a` JSON and to `smartctl -H` / `smartctl -A` text and
// compares what the two production parsers hand to the verdict layer:
//
//	JSON: applySATASmartJSON (nvme_linux.go)        -> SATADevice
//	text: parseSMARTHealth + parseSMARTAttributes (disk_linux.go) -> SMARTInfo
//
// ORACLE (the verdict INPUTS; each is a flag/count the analyzers threshold on):
//
//   - health: SATADevice.SmartOK == SMARTInfo.Healthy (CRIT "SMART FAILED" in both
//     checkNVMe and checkDisk).
//   - failure counters: SMARTInfo.MediaErrors (text lumps reallocated + pending +
//     uncorrectable into one counter, disk_linux.go:isSATAFailureAttr) must equal the
//     JSON sum of the three, so "any early-failure counter > 0" agrees.
//   - temperature and power-on hours (the 55°C WARN and 43800 h INFO gates), including
//     the packed "43 (Min/Max 20/60)" and "39481h+12m+3.5s" raw spellings.
//
// ALLOWED, EXPLICIT DIFFERENCES (excluded by construction, none silently skipped):
//
//  1. JSON with NO smart_status (USB bridge / RAID member / virtual disk) leaves
//     SmartRead=false, whereas the text path then reports "no health status
//     reported" as an error. Both are the UNVERIFIED verdict by design, so the model
//     always carries a verdict.
//  2. SAS drives: the text form has no ATA attribute table (counters come from the
//     error-counter log, which no parser reads) and JSON has no ata_smart_attributes.
//     For the SAS variant only the health verdict and temperature are compared;
//     counters are excluded because NEITHER parser can express them.
//  3. SEVERITY SPLIT (candidate finding, NOT asserted here): the JSON analyzer
//     scores uncorrectable sectors CRIT (heuristics_storage.go:388) while the text
//     analyzer lumps them into MediaErrors, scored WARN (heuristics_storage.go:1470).
//     The two PARSERS agree (asserted above); the divergence is in the two analyzers
//     and is reported separately, not fixed in this test-only change.
func FuzzSmartctlJSONTextDifferential(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0, 40, 10})        // healthy, clean
	f.Add([]byte{0, 0, 0, 0, 40, 10})        // FAILED, no counters
	f.Add([]byte{1, 1, 0, 0, 40, 10})        // reallocated only
	f.Add([]byte{1, 0, 1, 0, 40, 10})        // pending only
	f.Add([]byte{1, 0, 0, 1, 40, 10})        // uncorrectable only (finding 3)
	f.Add([]byte{1 | 4, 0, 0, 0, 43, 10})    // packed temperature spelling
	f.Add([]byte{1 | 8, 0, 0, 0, 40, 255})   // hours with h+m+s suffix, > 43800 h
	f.Add([]byte{1 | 2, 0, 0, 0, 40, 10})    // SAS OK
	f.Add([]byte{2, 0, 0, 0, 40, 10})        // SAS failing
	f.Add([]byte{1, 3, 7, 11, 54, 254})      // large counters, near temp gate
	f.Add([]byte{0, 255, 255, 255, 119, 99}) // failed + large counters, extreme temp
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, raw []byte) {
		d := smartFuzzDriveFromBytes(raw)
		jsonOut, healthOut, attrOut := renderSmartctlJSON(d), renderSmartctlHealthText(d), renderSmartctlAttrsText(d)

		var sata models.SATADevice
		applySATASmartJSON(jsonOut, &sata)
		healthy, ok := parseSMARTHealth(healthOut)
		smart := &models.SMARTInfo{}
		parseSMARTAttributes(attrOut, smart)

		// Vacuity guards: both parsers must have read the verdict at all.
		if !sata.SmartRead {
			t.Fatalf("JSON parser read no smart_status for model %+v\n json=%s", d, jsonOut)
		}
		if !ok {
			t.Fatalf("text parser found no health verdict for model %+v\n health=%q", d, healthOut)
		}

		if sata.SmartOK != healthy {
			t.Fatalf("SMART HEALTH VERDICT DIVERGENCE: json SmartOK=%v text Healthy=%v model=%+v\n json=%s\n health=%q",
				sata.SmartOK, healthy, d, jsonOut, healthOut)
		}
		if sata.TempC != smart.Temperature {
			t.Fatalf("SMART TEMPERATURE DIVERGENCE: json=%d text=%d model=%+v\n json=%s\n attrs=%q", sata.TempC, smart.Temperature, d, jsonOut, attrOut)
		}
		if d.sas {
			return // allowlist item 2: counters and hours are not expressible
		}
		jsonSum := int64(sata.ReallocatedSectors) + int64(sata.PendingSectors) + int64(sata.UncorrectableErrors)
		if jsonSum != smart.MediaErrors || (jsonSum > 0) != (smart.MediaErrors > 0) {
			t.Fatalf("SMART FAILURE-COUNTER DIVERGENCE: json realloc+pending+uncorr=%d text MediaErrors=%d model=%+v\n json=%s\n attrs=%q",
				jsonSum, smart.MediaErrors, d, jsonOut, attrOut)
		}
		if sata.PowerOnHours != smart.PowerOnHours {
			t.Fatalf("SMART POWER-ON-HOURS DIVERGENCE: json=%d text=%d model=%+v\n json=%s\n attrs=%q", sata.PowerOnHours, smart.PowerOnHours, d, jsonOut, attrOut)
		}
	})
}
