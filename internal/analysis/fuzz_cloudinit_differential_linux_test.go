//go:build linux

package analysis

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/runner"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// FuzzCloudInitJSONTextDifferential (DD-JSONTEXT-DIFF-2) renders one abstract
// cloud-init state to `cloud-init status --format=json` and to the plain
// `cloud-init status` text of old releases ("status: <word>"), drives each through
// the REAL collectors.CloudInitCollector.Collect (JSON first, text only when the
// JSON form is unavailable — cloudinit_linux.go:56-66) and the REAL
// ApplyThresholds → checkCloudInit, and compares the VERDICT.
//
// The collector exits non-zero to REPORT state (1=error, 2=degraded); both
// renderers use the faithful exit code, so the "parse stdout regardless of exit
// code" rule (cloudinit_linux.go:49-55) is part of what is compared.
//
// ORACLE:
//
//   - O1 EQUALITY on the facts BOTH formats can express (the status word): the
//     ordered insight severities for Check "CloudInit" must be identical.
//   - O2 FLOOR on the facts only JSON can express (errors, recoverable_errors,
//     extended_status): the JSON verdict must never be LESS severe than the text
//     verdict of the same machine (the text form may only lose information, never
//     invent a worse state). This is the allowlist of the known difference: the
//     plain text form carries a single "status:" line, so a failed or degraded run
//     reported only through JSON-only fields is visible to JSON alone
//     (parseCloudInitText reads only "status:"). That loss is old-cloud-init
//     behaviour dashdiag cannot recover; it is asserted as a direction, not skipped.
//
// Status vocabulary is the real cloud-init set (done, error, running, disabled,
// "not started"); free-form fuzzed words are not text a real cloud-init prints and
// would only test the renderer.
func FuzzCloudInitJSONTextDifferential(f *testing.F) {
	// POSITIVE CONTROL: a failed instance must be CRIT in BOTH dialects.
	for _, d := range cloudInitDialects() {
		_, ins := driveCloudInit(f, d, cloudInitFuzzState{status: "error"})
		if worstClass(ins) != "CRIT" || len(ins) != 1 {
			f.Fatalf("positive control: %s verdict=%q count=%d, want CRIT/1: %+v", d.name, worstClass(ins), len(ins), ins)
		}
	}

	// Bytes: status index, flags (bit0 errors, bit1 recoverable, bit2 degraded
	// extended_status), datasource index.
	f.Add([]byte{0, 0, 0})
	f.Add([]byte{1, 0, 1}) // error
	f.Add([]byte{2, 0, 2}) // running
	f.Add([]byte{3, 0, 0}) // disabled
	f.Add([]byte{4, 0, 1}) // not started
	f.Add([]byte{0, 1, 1}) // done + JSON-only errors: JSON CRIT, text silent (O2 direction)
	f.Add([]byte{0, 2, 1}) // done + JSON-only recoverable errors
	f.Add([]byte{0, 4, 2}) // done + degraded extended_status
	f.Add([]byte{1, 7, 0}) // everything at once
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, raw []byte) {
		s := cloudInitFuzzStateFromBytes(raw)
		var jsonRes, textRes []models.Insight
		for _, d := range cloudInitDialects() {
			info, ins := driveCloudInit(t, d, s)
			if info == nil || info.StatusUnverified {
				// Vacuity guard: both renderers emit a parseable status, so a
				// parser that fails to read it must not pass by agreeing on silence.
				t.Fatalf("%s: status not read for state %+v (info=%+v)", d.name, s, info)
			}
			if d.name == "json" {
				jsonRes = ins
			} else {
				textRes = ins
			}
		}

		if !s.jsonOnly() {
			// O1: only status-word facts: strict equality of verdict.
			if len(jsonRes) != len(textRes) {
				t.Fatalf("CLOUD-INIT JSON/text VERDICT DIVERGENCE: state=%+v\n json: %+v\n text: %+v", s, jsonRes, textRes)
			}
			for i := range jsonRes {
				if jsonRes[i].Level != textRes[i].Level {
					t.Fatalf("CLOUD-INIT JSON/text SEVERITY DIVERGENCE at %d: json=%q text=%q state=%+v", i, jsonRes[i].Level, textRes[i].Level, s)
				}
			}
			return
		}
		// O2: JSON-only facts present — JSON may be worse, never better.
		if classRank(worstClass(jsonRes)) < classRank(worstClass(textRes)) {
			t.Fatalf("CLOUD-INIT text verdict WORSE than JSON for the same machine: state=%+v\n json=%s %+v\n text=%s %+v",
				s, worstClass(jsonRes), jsonRes, worstClass(textRes), textRes)
		}
	})
}

func classRank(c string) int {
	switch c {
	case "CRIT":
		return 3
	case "WARN":
		return 2
	case "INFO":
		return 1
	}
	return 0
}

type cloudInitFuzzState struct {
	status      string
	datasource  string
	errors      bool // JSON-only
	recoverable bool // JSON-only
	degraded    bool // JSON-only (extended_status)
}

func (s cloudInitFuzzState) jsonOnly() bool { return s.errors || s.recoverable || s.degraded }

var (
	cloudInitFuzzStatuses    = []string{"done", "error", "running", "disabled", "not started"}
	cloudInitFuzzDatasources = []string{"", "DataSourceEc2", "DataSourceNoCloud", "DataSourceGCE"}
)

func cloudInitFuzzStateFromBytes(raw []byte) cloudInitFuzzState {
	get := func(i int) int {
		if i < len(raw) {
			return int(raw[i])
		}
		return 0
	}
	return cloudInitFuzzState{
		status:      cloudInitFuzzStatuses[get(0)%len(cloudInitFuzzStatuses)],
		errors:      get(1)&1 != 0,
		recoverable: get(1)&2 != 0,
		degraded:    get(1)&4 != 0,
		datasource:  cloudInitFuzzDatasources[get(2)%len(cloudInitFuzzDatasources)],
	}
}

// exitCode mirrors `cloud-init status` exit semantics: 1 = error, 2 = degraded.
func (s cloudInitFuzzState) exitCode() int {
	switch {
	case s.status == "error":
		return 1
	case s.degraded || s.recoverable:
		return 2
	}
	return 0
}

// renderCloudInitJSON is modelled on a real 23.x capture, independently of the
// production cloudInitStatusJSON (extra keys the parser ignores).
func renderCloudInitJSON(s cloudInitFuzzState) string {
	ext := s.status
	if s.degraded {
		ext = "degraded " + s.status
	}
	doc := struct {
		BootStatusCode    string              `json:"boot_status_code"`
		DataSource        string              `json:"datasource"`
		Detail            string              `json:"detail"`
		Errors            []string            `json:"errors"`
		RecoverableErrors map[string][]string `json:"recoverable_errors"`
		ExtendedStatus    string              `json:"extended_status"`
		InitStart         float64             `json:"init"`
		LastUpdate        string              `json:"last_update"`
		Status            string              `json:"status"`
	}{
		BootStatusCode: "enabled-by-generator", DataSource: s.datasource, Detail: "DataSource " + s.datasource,
		Errors: []string{}, RecoverableErrors: map[string][]string{}, ExtendedStatus: ext,
		LastUpdate: "Thu, 01 Jan 1970 00:00:07 +0000", Status: s.status,
	}
	if s.errors {
		doc.Errors = []string{"Failed to run module scripts-user (scripts in /var/lib/cloud/instance/scripts)"}
	}
	if s.recoverable {
		doc.RecoverableErrors["WARNING"] = []string{"Failed at merging in cloud config part from p-01: empty cloud config"}
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

type cloudInitDialect struct {
	name   string
	bundle func(cloudInitFuzzState) *source.Bundle
}

func cloudInitDialects() []cloudInitDialect {
	return []cloudInitDialect{
		{"json", func(s cloudInitFuzzState) *source.Bundle {
			b := source.NewBundle()
			b.PutCmd("cloud-init", []string{"status", "--format=json"}, renderCloudInitJSON(s), s.exitCode())
			return b
		}},
		{"text", func(s cloudInitFuzzState) *source.Bundle {
			b := source.NewBundle()
			// An old cloud-init rejects --format=json: no usable stdout.
			b.PutCmd("cloud-init", []string{"status", "--format=json"}, "", 2)
			b.PutCmd("cloud-init", []string{"status"}, fmt.Sprintf("status: %s\n", s.status), s.exitCode())
			return b
		}},
	}
}

func driveCloudInit(tb testing.TB, d cloudInitDialect, s cloudInitFuzzState) (*models.CloudInitInfo, []models.Insight) {
	tb.Helper()
	prev := collectors.SetSource(source.NewReplay(d.bundle(s)))
	defer collectors.SetSource(prev)

	data, err := collectors.NewCloudInitCollector().Collect(context.Background())
	if err != nil {
		tb.Fatalf("%s: Collect error: %v", d.name, err)
	}
	info, ok := data.(*models.CloudInitInfo)
	if !ok || info == nil {
		tb.Fatalf("%s: Collect returned %T, want *models.CloudInitInfo", d.name, data)
	}
	thresh := DefaultThresholds(platform.EnvBareMetal)
	all := ApplyThresholds([]runner.Result{{Name: "CloudInit", Data: info}}, thresh, platform.EnvBareMetal, platform.ContainerContext{})
	var ins []models.Insight
	for _, i := range all {
		if i.Check == cloudCatInit {
			ins = append(ins, i)
		}
	}
	return info, ins
}
