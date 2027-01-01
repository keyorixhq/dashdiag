package analysis

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/source"
	"github.com/keyorixhq/dashdiag/internal/yamlsafe"
)

// PolicyFile is the YAML structure for a dsd policy file.
// Only fields set in the file override defaults. A key the file does not
// know, a threshold or count written as 0, an empty file and a second YAML
// document are errors, not silently ignored (see LoadPolicy).
//
// Example policy file:
//
//	# dsd policy — CI gate thresholds
//	ram_warn_pct: 70
//	ram_crit_pct: 90
//	disk_warn_pct: 75
//	disk_crit_pct: 85
//	deny:
//	  - WARN    # fail CI on any WARN or CRIT
type PolicyFile struct {
	// Memory
	RAMWarnPct  float64 `yaml:"ram_warn_pct"`
	RAMCritPct  float64 `yaml:"ram_crit_pct"`
	SlabWarnPct float64 `yaml:"slab_warn_pct"`

	// CPU
	CPULoadWarnMultiplier float64 `yaml:"cpu_load_warn_multiplier"`
	CPULoadCritMultiplier float64 `yaml:"cpu_load_crit_multiplier"`

	// Disk
	DiskWarnPct float64 `yaml:"disk_warn_pct"`
	DiskCritPct float64 `yaml:"disk_crit_pct"`

	// Swap
	SwapWarnPct      float64 `yaml:"swap_warn_pct"`
	SwapCritPct      float64 `yaml:"swap_crit_pct"`
	SwapActivityWarn float64 `yaml:"swap_activity_warn"`
	SwapActivityCrit float64 `yaml:"swap_activity_crit"`

	// IO
	IOAwaitWarnMs float64 `yaml:"io_await_warn_ms"`
	IOAwaitCritMs float64 `yaml:"io_await_crit_ms"`
	IOUtilWarnPct float64 `yaml:"io_util_warn_pct"`
	IOUtilCritPct float64 `yaml:"io_util_crit_pct"`

	// NTP
	NTPOffsetWarnMs float64 `yaml:"ntp_offset_warn_ms"`
	NTPOffsetCritMs float64 `yaml:"ntp_offset_crit_ms"`

	// File descriptors
	FDSystemWarnPct float64 `yaml:"fd_system_warn_pct"`
	FDSystemCritPct float64 `yaml:"fd_system_crit_pct"`

	// Processes
	ZombieWarnCount int `yaml:"zombie_warn_count"`
	HungDStateCrit  int `yaml:"hung_d_state_crit"`

	// Deny — which levels cause non-zero exit: ["WARN", "CRIT"] or ["CRIT"]
	// Default (empty): exit non-zero on CRIT only.
	Deny []string `yaml:"deny"`
}

// LoadPolicy parses a policy YAML file and returns the PolicyFile.
// maxPolicyFileBytes bounds how large a policy YAML file LoadPolicy will
// read. A real policy file (a handful of threshold overrides) is a few
// hundred bytes; this is generous headroom while still stopping an
// oversized or corrupted file from being read fully into memory before
// yaml.Unmarshal ever runs.
const maxPolicyFileBytes = 1 << 20 // 1 MiB

func LoadPolicy(path string) (*PolicyFile, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("cannot stat policy file %q: %w", path, err)
	}
	if fi.Size() > maxPolicyFileBytes {
		return nil, fmt.Errorf("policy file %q is %d bytes, exceeds %d byte limit", path, fi.Size(), maxPolicyFileBytes)
	}
	data, err := os.ReadFile(path) // #nosec G304 -- user-provided path, expected; size-checked above
	if err != nil {
		return nil, fmt.Errorf("cannot read policy file %q: %w", path, err)
	}
	var p PolicyFile
	if err := unmarshalPolicy(data, &p); err != nil {
		// The parser's message can quote the offending value verbatim.
		return nil, fmt.Errorf("cannot parse policy file %q: %s", path, source.SanitizeText(err.Error()))
	}
	if err := validatePolicy(&p); err != nil {
		return nil, fmt.Errorf("policy file %q: %s", path, source.SanitizeText(err.Error()))
	}
	return &p, nil
}

// unmarshalPolicy decodes one policy document strictly. Each of these used to
// pass quietly and left the operator believing a gate was active:
//   - an unknown key (a typo such as ram_warn_pc, or Deny in the wrong case);
//   - a threshold or count written as 0, which means "unset" internally;
//   - an empty file, a comments-only file or an empty mapping;
//   - a second YAML document after "---", which was never read;
//   - an empty deny list.
func unmarshalPolicy(data []byte, p *PolicyFile) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("the file is empty: a policy sets at least one key")
		}
		return err
	}
	var next yaml.Node
	if err := dec.Decode(&next); err == nil {
		return errors.New("the file holds more than one YAML document; only the first would be used")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	if root.Kind == 0 {
		return errors.New("the file is empty: a policy sets at least one key")
	}
	if err := yamlsafe.CheckDuplicateKeys(&root); err != nil {
		return err
	}
	top := &root
	if top.Kind == yaml.DocumentNode && len(top.Content) == 1 {
		top = top.Content[0]
	}
	if top.Kind != yaml.MappingNode {
		return errors.New("the file must be a mapping of policy keys to values")
	}
	if len(top.Content) == 0 {
		return errors.New("the file sets no key: a policy sets at least one key")
	}
	known := policyKeyKinds()
	for i := 0; i+1 < len(top.Content); i += 2 {
		key, val := top.Content[i], top.Content[i+1]
		kind, ok := known[key.Value]
		if key.Kind != yaml.ScalarNode || !ok {
			return fmt.Errorf("unknown key %q (keys are lower-case, like ram_warn_pct and deny; see \"dsd policy init\")", truncateKey(key.Value))
		}
		switch kind {
		case reflect.Float64, reflect.Int:
			var f float64
			if val.Decode(&f) == nil && f == 0 {
				return fmt.Errorf("%s: 0 is not a threshold; remove the key to use the default", key.Value)
			}
		case reflect.Slice:
			if val.Kind == yaml.SequenceNode && len(val.Content) == 0 {
				return fmt.Errorf("%s: the list is empty; name WARN and/or CRIT, or remove the key", key.Value)
			}
		}
	}
	return root.Decode(p)
}

// policyKeyKinds maps each yaml key of PolicyFile to the kind of its field.
func policyKeyKinds() map[string]reflect.Kind {
	t := reflect.TypeOf(PolicyFile{})
	out := make(map[string]reflect.Kind, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ","); name != "" {
			out[name] = t.Field(i).Type.Kind()
		}
	}
	return out
}

// truncateKey keeps an absurdly long key out of an error message.
func truncateKey(k string) string {
	if r := []rune(k); len(r) > 48 {
		return string(r[:48]) + "..."
	}
	return k
}

// pctField names a percentage-typed PolicyFile field for range validation.
type pctField struct {
	name string
	val  float64
}

// validatePolicy rejects threshold values that would silently defeat the CI
// health gate: a percentage above 100 (or the YAML 1.1 literal ".inf", which
// go.yaml.in/yaml/v4 accepts as +Inf) makes the corresponding WARN/CRIT
// classification permanently unreachable, since the underlying metric can
// never reach it. It also validates Deny entries are recognized level names
// (case-insensitive) and normalizes them to upper-case in place, so a typo'd
// or wrong-case deny list ("warn" instead of "WARN") is caught as a config
// error instead of silently behaving as "deny nothing".
func validatePolicy(p *PolicyFile) error {
	pcts := []pctField{
		{"ram_warn_pct", p.RAMWarnPct}, {"ram_crit_pct", p.RAMCritPct},
		{"slab_warn_pct", p.SlabWarnPct},
		{"disk_warn_pct", p.DiskWarnPct}, {"disk_crit_pct", p.DiskCritPct},
		{"swap_warn_pct", p.SwapWarnPct}, {"swap_crit_pct", p.SwapCritPct},
		{"io_util_warn_pct", p.IOUtilWarnPct}, {"io_util_crit_pct", p.IOUtilCritPct},
		{"fd_system_warn_pct", p.FDSystemWarnPct}, {"fd_system_crit_pct", p.FDSystemCritPct},
	}
	for _, f := range pcts {
		if f.val == 0 {
			continue // unset — defaults apply
		}
		if math.IsInf(f.val, 0) || math.IsNaN(f.val) || f.val < 0 || f.val > 100 {
			return fmt.Errorf("%s: %v is not a valid percentage (must be > 0 and <= 100)", f.name, f.val)
		}
	}

	// Non-percentage numeric fields must still be finite and non-negative —
	// ".inf"/negative values are nonsensical thresholds that never trip.
	others := []pctField{
		{"cpu_load_warn_multiplier", p.CPULoadWarnMultiplier}, {"cpu_load_crit_multiplier", p.CPULoadCritMultiplier},
		{"swap_activity_warn", p.SwapActivityWarn}, {"swap_activity_crit", p.SwapActivityCrit},
		{"io_await_warn_ms", p.IOAwaitWarnMs}, {"io_await_crit_ms", p.IOAwaitCritMs},
		{"ntp_offset_warn_ms", p.NTPOffsetWarnMs}, {"ntp_offset_crit_ms", p.NTPOffsetCritMs},
	}
	for _, f := range others {
		if f.val == 0 {
			continue
		}
		if math.IsInf(f.val, 0) || math.IsNaN(f.val) || f.val < 0 {
			return fmt.Errorf("%s: %v is not a valid threshold (must be finite and >= 0)", f.name, f.val)
		}
	}

	if p.ZombieWarnCount < 0 {
		return fmt.Errorf("zombie_warn_count: %d is not a valid count (must be > 0)", p.ZombieWarnCount)
	}
	if p.HungDStateCrit < 0 {
		return fmt.Errorf("hung_d_state_crit: %d is not a valid count (must be > 0)", p.HungDStateCrit)
	}
	// A warn level above its crit level can never be reached as a warning. The
	// other side may be the built-in default, so compare after the defaults are
	// applied. The io_await pair depends on the host (cloud, container) and is
	// checked at run time by CheckPolicyAgainst.
	if err := checkPolicyOrder(p, ApplyPolicy(DefaultThresholds(platform.EnvBareMetal), p), false); err != nil {
		return err
	}

	for i, d := range p.Deny {
		u := strings.ToUpper(strings.TrimSpace(d))
		if u != "WARN" && u != "CRIT" {
			return fmt.Errorf("deny[%d]: %q is not a recognized level (must be WARN or CRIT)", i, d)
		}
		p.Deny[i] = u
	}

	return nil
}

// CheckPolicyAgainst reports a warn threshold above its crit threshold once the
// policy is applied to t, the thresholds of the host that is about to be
// checked. LoadPolicy cannot do this for io_await_warn_ms/io_await_crit_ms when
// the file sets only one of them: the other side is the host's default.
func CheckPolicyAgainst(t Thresholds, p *PolicyFile) error {
	if p == nil {
		return nil
	}
	return checkPolicyOrder(p, ApplyPolicy(t, p), true)
}

// checkPolicyOrder verifies warn <= crit for every pair the policy touches, on
// the thresholds after the policy was applied (t).
func checkPolicyOrder(p *PolicyFile, t Thresholds, includeIO bool) error {
	pairs := []struct {
		warnKey, critKey  string
		setWarn, setCrit  float64 // as written in the file
		warn, crit        float64 // after defaults and policy
		skipUnlessBothSet bool
	}{
		{"ram_warn_pct", "ram_crit_pct", p.RAMWarnPct, p.RAMCritPct, t.RAMWarnPct, t.RAMCritPct, false},
		{"disk_warn_pct", "disk_crit_pct", p.DiskWarnPct, p.DiskCritPct, t.DiskWarnPct, t.DiskCritPct, false},
		{"swap_warn_pct", "swap_crit_pct", p.SwapWarnPct, p.SwapCritPct, t.SwapWarnPct, t.SwapCritPct, false},
		{"swap_activity_warn", "swap_activity_crit", p.SwapActivityWarn, p.SwapActivityCrit, t.SwapActivityWarn, t.SwapActivityCrit, false},
		{"cpu_load_warn_multiplier", "cpu_load_crit_multiplier", p.CPULoadWarnMultiplier, p.CPULoadCritMultiplier, t.CPULoadWarnMultiplier, t.CPULoadCritMultiplier, false},
		{"io_util_warn_pct", "io_util_crit_pct", p.IOUtilWarnPct, p.IOUtilCritPct, t.IOUtilWarnPctSSD, t.IOUtilCritPctSSD, false},
		{"ntp_offset_warn_ms", "ntp_offset_crit_ms", p.NTPOffsetWarnMs, p.NTPOffsetCritMs, t.NTPOffsetWarnMs, t.NTPOffsetCritMs, false},
		{"fd_system_warn_pct", "fd_system_crit_pct", p.FDSystemWarnPct, p.FDSystemCritPct, t.FDSystemWarnPct, t.FDSystemCritPct, false},
		{"io_await_warn_ms", "io_await_crit_ms", p.IOAwaitWarnMs, p.IOAwaitCritMs, t.IOAwaitWarnMsSSD, t.IOAwaitCritMsSSD, true},
	}
	for _, q := range pairs {
		if q.setWarn <= 0 && q.setCrit <= 0 {
			continue
		}
		if q.skipUnlessBothSet && !includeIO && (q.setWarn <= 0 || q.setCrit <= 0) {
			continue
		}
		if q.warn > q.crit {
			src := ""
			switch {
			case q.setCrit <= 0:
				src = fmt.Sprintf(" (the default; set %s too)", q.critKey)
			case q.setWarn <= 0:
				src = fmt.Sprintf(" (the default; set %s too)", q.warnKey)
			}
			return fmt.Errorf("%s %v is above %s %v%s: the warning level can never be reached", q.warnKey, q.warn, q.critKey, q.crit, src)
		}
	}
	return nil
}

// ApplyPolicy overrides threshold fields from a policy file.
// Only non-zero values in the policy override the defaults.
func ApplyPolicy(t Thresholds, p *PolicyFile) Thresholds {
	if p == nil {
		return t
	}
	// A threshold the user set is the user's call: the harm-based levels
	// (harm.go) never lower a finding whose threshold came from the policy file.
	t.RAMSetByPolicy = p.RAMWarnPct > 0 || p.RAMCritPct > 0
	t.CPUSetByPolicy = p.CPULoadWarnMultiplier > 0 || p.CPULoadCritMultiplier > 0
	t.SwapSetByPolicy = p.SwapWarnPct > 0 || p.SwapCritPct > 0 || p.SwapActivityWarn > 0 || p.SwapActivityCrit > 0
	t.DiskSetByPolicy = p.DiskWarnPct > 0 || p.DiskCritPct > 0
	if p.RAMWarnPct > 0 {
		t.RAMWarnPct = p.RAMWarnPct
	}
	if p.RAMCritPct > 0 {
		t.RAMCritPct = p.RAMCritPct
	}
	if p.SlabWarnPct > 0 {
		t.SlabWarnPct = p.SlabWarnPct
	}
	if p.CPULoadWarnMultiplier > 0 {
		t.CPULoadWarnMultiplier = p.CPULoadWarnMultiplier
	}
	if p.CPULoadCritMultiplier > 0 {
		t.CPULoadCritMultiplier = p.CPULoadCritMultiplier
	}
	if p.DiskWarnPct > 0 {
		t.DiskWarnPct = p.DiskWarnPct
	}
	if p.DiskCritPct > 0 {
		t.DiskCritPct = p.DiskCritPct
	}
	if p.SwapWarnPct > 0 {
		t.SwapWarnPct = p.SwapWarnPct
	}
	if p.SwapCritPct > 0 {
		t.SwapCritPct = p.SwapCritPct
	}
	if p.SwapActivityWarn > 0 {
		t.SwapActivityWarn = p.SwapActivityWarn
	}
	if p.SwapActivityCrit > 0 {
		t.SwapActivityCrit = p.SwapActivityCrit
	}
	if p.IOAwaitWarnMs > 0 {
		t.IOAwaitWarnMsSSD = p.IOAwaitWarnMs
	}
	if p.IOAwaitCritMs > 0 {
		t.IOAwaitCritMsSSD = p.IOAwaitCritMs
	}
	if p.IOUtilWarnPct > 0 {
		t.IOUtilWarnPctSSD = p.IOUtilWarnPct
	}
	if p.IOUtilCritPct > 0 {
		t.IOUtilCritPctSSD = p.IOUtilCritPct
	}
	if p.NTPOffsetWarnMs > 0 {
		t.NTPOffsetWarnMs = p.NTPOffsetWarnMs
	}
	if p.NTPOffsetCritMs > 0 {
		t.NTPOffsetCritMs = p.NTPOffsetCritMs
	}
	if p.FDSystemWarnPct > 0 {
		t.FDSystemWarnPct = p.FDSystemWarnPct
	}
	if p.FDSystemCritPct > 0 {
		t.FDSystemCritPct = p.FDSystemCritPct
	}
	if p.ZombieWarnCount > 0 {
		t.ZombieWarnCount = p.ZombieWarnCount
	}
	if p.HungDStateCrit > 0 {
		t.HungDStateCrit = p.HungDStateCrit
	}
	return t
}

// PolicyDeniesLevel returns true when the policy's deny list includes the given level.
// An empty deny list defaults to denying CRIT only.
func PolicyDeniesLevel(p *PolicyFile, level string) bool {
	if p == nil || len(p.Deny) == 0 {
		return level == "CRIT"
	}
	return slices.Contains(p.Deny, level)
}

// PolicyInitTemplate returns a starter policy YAML with comments.
// Intended for: dsd policy init > .dsd-policy.yaml
const PolicyInitTemplate = `# DashDiag policy file — CI gate thresholds
# Place at: .dsd-policy.yaml (project root) or specify with --policy PATH
# Usage:    dsd health --policy .dsd-policy.yaml
#
# Only fields listed here override defaults. Remove or comment out
# any field to use the DashDiag default value.
#
# Exit codes: 0 = all OK, 1 = WARN, 2 = CRIT
# deny controls which levels cause non-zero exit:
deny:
  - CRIT         # fail CI on any CRIT (default)
  # - WARN       # uncomment to also fail on any WARN

# Memory thresholds (%)
ram_warn_pct: 80
ram_crit_pct: 95

# CPU load as multiplier of core count (0.9 = 90% of cores)
cpu_load_warn_multiplier: 0.7
cpu_load_crit_multiplier: 0.9

# Disk usage thresholds (%)
disk_warn_pct: 80
disk_crit_pct: 90

# Swap usage thresholds (%)
swap_warn_pct: 20
swap_crit_pct: 60

# IO await latency (ms) — tune per storage type
io_await_warn_ms: 2
io_await_crit_ms: 10

# NTP offset thresholds (ms)
ntp_offset_warn_ms: 100
ntp_offset_crit_ms: 500
`
