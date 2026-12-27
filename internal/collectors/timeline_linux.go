//go:build linux

package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

const tlTimeFmt = "15:04:05"

// TimelineCollector merges journal errors, dmesg kernel events, and load
// spikes into a single chronological incident timeline.
type TimelineCollector struct {
	WindowHours int // how many hours back to look (default 1)
}

// incidentGapSec is the quiet gap that separates one incident from the next:
// events more than this many seconds apart are treated as unrelated incidents.
// Two minutes captures a typical crash-restart-cascade burst without merging
// unrelated blips that happen to share the same window. Lives in the linux
// collector (its only caller) so the cross-platform incident logic doesn't carry
// a const that reads as unused on non-linux builds.
const incidentGapSec int64 = 120

func NewTimelineCollector(hours int) *TimelineCollector {
	if hours <= 0 {
		hours = 1
	}
	return &TimelineCollector{WindowHours: hours}
}

func (c *TimelineCollector) Name() string           { return "Timeline" }
func (c *TimelineCollector) Timeout() time.Duration { return 20 * time.Second }

func (c *TimelineCollector) Collect(ctx context.Context) (interface{}, error) {
	info := &models.TimelineInfo{WindowHours: c.WindowHours}
	since := time.Now().Add(-time.Duration(c.WindowHours) * time.Hour)

	// Collect from each source in parallel
	type result struct {
		events []models.TimelineEvent
		err    error
	}
	jCh := make(chan result, 1)
	dCh := make(chan result, 1)

	go func() {
		events, err := collectJournalEvents(ctx, since)
		jCh <- result{events, err}
	}()
	go func() {
		events, err := collectDmesgEvents(ctx, since)
		dCh <- result{events, err}
	}()

	jr := <-jCh
	dr := <-dCh

	// Both sources failed to read (e.g. non-root with dmesg_restrict=1 and a
	// restricted journal) → zero events means "nothing was read", not "no incidents".
	if jr.err != nil && dr.err != nil {
		info.SourcesUnavailable = true
	}
	// A single failed source is silent otherwise: dmesg-only failure is the common
	// case (kernel.dmesg_restrict=1 as non-root) and the journal still reads.
	info.UnreadSources = unreadTimelineSources(jr.err, dr.err)

	info.Events = append(info.Events, jr.events...)
	info.Events = append(info.Events, dr.events...)

	// Load average spikes from /proc/loadavg (current) + journald cpu pressure events
	info.LoadSpikes = collectLoadSpikes(ctx, since)

	// Sort all events chronologically
	sort.Slice(info.Events, func(i, j int) bool {
		return info.Events[i].TimestampUnix < info.Events[j].TimestampUnix
	})

	// Deduplicate: same unit+message within the same minute → collapse to one entry
	info.Events = deduplicateEvents(info.Events)

	// Annotate known patterns with inspect/fix hints
	info.Events = annotateHints(info.Events)

	// Cluster into incidents on the full, time-sorted set — before the display
	// cap below (filterTopEvents reorders CRITs first and truncates, which would
	// break time-gap clustering).
	info.Incidents = GroupIncidents(info.Events, incidentGapSec)

	// Cap at 200 events — show the most significant
	if len(info.Events) > 200 {
		info.Events = filterTopEvents(info.Events, 200)
	}

	for _, e := range info.Events {
		switch e.Level {
		case "CRIT":
			info.CritCount++
		case "WARN":
			info.WarnCount++
		}
	}

	return info, nil
}

// unreadTimelineSources names each event source whose read failed.
func unreadTimelineSources(journalErr, dmesgErr error) []string {
	var out []string
	if journalErr != nil {
		out = append(out, "journald")
	}
	if dmesgErr != nil {
		out = append(out, "kernel log")
	}
	return out
}

// ── journal events ────────────────────────────────────────────────────────────

// collectJournalEvents reads error/warning entries from journald as JSON.
func collectJournalEvents(ctx context.Context, since time.Time) ([]models.TimelineEvent, error) {
	sinceStr := since.Format("2006-01-02 15:04:05")
	jCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// Use JSON output for reliable field extraction
	args := []string{
		"journalctl", "--no-pager", "--output=json",
		"--since", sinceStr,
		"--priority=warning", // 0–4: emerg/alert/crit/err/warning
	}
	out, err := runCmd(jCtx, args[0], args[1:]...)
	if err != nil {
		return nil, err // journalctl unavailable — caller flags it if dmesg also failed
	}

	var events []models.TimelineEvent
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		ev := parseJournalLine(line)
		if ev != nil {
			events = append(events, *ev)
		}
		if len(events) >= 500 {
			break
		}
	}
	return events, nil
}

// parseJournalLine parses one JSON journal line into a TimelineEvent.
func parseJournalLine(line string) *models.TimelineEvent {
	var entry struct {
		RealtimeTimestamp string `json:"__REALTIME_TIMESTAMP"`
		Priority          string `json:"PRIORITY"`
		SyslogID          string `json:"SYSLOG_IDENTIFIER"`
		SystemdUnit       string `json:"_SYSTEMD_UNIT"`
		// RawMessage: journald exports a MESSAGE with non-UTF-8/binary content as a
		// JSON array of byte integers, not a string. A plain `string` field would
		// fail to unmarshal that line and silently drop the whole event.
		Message json.RawMessage `json:"MESSAGE"`
		Comm    string          `json:"_COMM"`
	}
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		return nil
	}
	us, _ := strconv.ParseInt(entry.RealtimeTimestamp, 10, 64)
	ts := time.Unix(us/1_000_000, 0)

	// Priority: 0=emerg, 1=alert, 2=crit, 3=err, 4=warning. Only escalate to CRIT
	// when PRIORITY actually parses as <=3 — a missing/garbled field must NOT
	// default to the worst level (that would inflate the CRIT count and verdict).
	level := "WARN"
	if prio, err := strconv.Atoi(strings.TrimSpace(entry.Priority)); err == nil && prio <= 3 {
		level = "CRIT"
	}

	unit := entry.SystemdUnit
	if unit == "" {
		unit = entry.SyslogID
	}
	if unit == "" {
		unit = entry.Comm
	}

	msg := truncateMessage(decodeJournalMessage(entry.Message))
	// Skip boring / noisy entries
	if isNoisyJournalEntry(unit, msg) {
		return nil
	}
	// The same benign-by-platform kernel errs (e.g. arm64 of_root PCI) also arrive
	// via journald — downgrade them here too, or they'd CRIT from this path even
	// after the dmesg copy was downgraded (the two don't always dedup).
	// internal-collectors-33-02: gated on !catastrophe, mirroring parseDmesgLine's
	// identical gate below — a message that legitimately contains BOTH a
	// catastrophe keyword and a benign substring (e.g. a crafted log line, or
	// coincidental overlap) must stay CRIT, never get silently downgraded to
	// INFO because isBenignKernelErr also happens to match.
	msgLower := strings.ToLower(msg)
	// The unit is not part of MESSAGE, so match "unit: message" too (irqbalance,
	// scaleway-vmagent are identified by their unit). Both CRIT and WARN downgrade:
	// a benign vendor/daemon line must not rank in the timeline at either level.
	if level != "INFO" && !isCatastropheKernelMsg(msgLower) &&
		(isBenignKernelErr(msgLower) || isBenignKernelErr(strings.ToLower(unit)+": "+msgLower)) {
		level = "INFO"
	}

	return &models.TimelineEvent{
		TimestampUnix: ts.Unix(),
		TimeStr:       ts.Format(tlTimeFmt),
		Source:        "journal",
		Level:         level,
		Unit:          stripServiceSuffix(unit),
		Message:       msg,
	}
}

// isNoisyJournalEntry returns true for entries that flood the timeline without
// adding value.
//
// internal-collectors-33-04: suppression is anchored to unit IDENTITY only,
// never to free-text message content. The previous version substring-matched
// the noisy list against BOTH unit and msg, so a genuinely unrelated CRIT/WARN
// whose message merely happened to mention "sudo" or "audit" anywhere in its
// text was discarded outright — entry loss, not just miscategorization, and it
// happened before dedup/CritCount/WarnCount ever saw the event. journalctl is
// already queried with --priority=warning (see collectJournalEvents), so every
// entry reaching this function is already CRIT or WARN; message-content
// filtering would therefore either never fire (harmless) or silently drop a
// real incident (harmful) — so it is not used at all here.
func isNoisyJournalEntry(unit, msg string) bool {
	// Systemd unit / syslog-identifier prefixes known to flood the timeline
	// with low-value entries (SELinux troubleshoot advisories, the audit
	// daemon and its audisp-* dispatcher children, sudo's own syslog
	// identifier, sshd per-connection units).
	noisyUnitPrefixes := []string{
		"setroubleshoot",
		"audit",
		"sudo",
		"sshd",
	}
	for _, prefix := range noisyUnitPrefixes {
		if strings.HasPrefix(unit, prefix) {
			return true
		}
	}
	// libpod container exit events are captured via dsd docker — skip here
	if strings.HasPrefix(unit, "libpod-") || strings.HasPrefix(msg, "libpod-") {
		return true
	}
	return false
}

// decodeJournalMessage extracts the MESSAGE text whether journald rendered it as
// a JSON string (the common case) or as an array of byte integers (used for
// content that is not valid UTF-8). Returns "" if neither form decodes.
func decodeJournalMessage(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	// Array-of-bytes form: [104,101,...]. encoding/json maps []byte to base64, so
	// decode into []int and rebuild the bytes ourselves.
	// internal-collectors-33-01: json.Unmarshal(raw, &nums) would allocate a
	// []int sized to whatever the field claims (~24B/element including decoder
	// overhead) before truncateMessage ever gets a chance to trim it — a
	// crafted MESSAGE field near the subprocess output cap could balloon into
	// several hundred MB from one log line. Decode token-by-token instead and
	// stop well past what a 140-rune truncated message could ever need.
	const maxJournalByteArrayLen = 4096
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return ""
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return ""
	}
	bs := make([]byte, 0, maxJournalByteArrayLen)
	for dec.More() {
		if len(bs) >= maxJournalByteArrayLen {
			break
		}
		var n int
		if err := dec.Decode(&n); err != nil {
			return ""
		}
		bs = append(bs, byte(n))
	}
	return string(bs)
}

// truncateMessage caps a message at 140 runes (not bytes) so a multi-byte rune is
// never split into invalid UTF-8 at the boundary.
func truncateMessage(s string) string {
	const maxLen = 140
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen]) + "…"
}

// deduplicateEvents collapses identical unit+level events within the same minute.
func deduplicateEvents(events []models.TimelineEvent) []models.TimelineEvent {
	type key struct {
		minuteUnix int64
		level      string
		unit       string
		msgPrefix  string // first 40 chars
	}
	seen := make(map[key]*models.TimelineEvent)
	var order []*models.TimelineEvent

	for i := range events {
		e := &events[i]
		prefix := e.Message
		if len(prefix) > 40 {
			prefix = prefix[:40]
		}
		k := key{
			minuteUnix: e.TimestampUnix / 60,
			level:      e.Level,
			unit:       e.Unit,
			msgPrefix:  prefix,
		}
		if existing, ok := seen[k]; ok {
			existing.Count++
		} else {
			e.Count = 1
			seen[k] = e
			order = append(order, e)
		}
	}

	result := make([]models.TimelineEvent, len(order))
	for i, e := range order {
		result[i] = *e
	}
	return result
}

// stripServiceSuffix shortens "k3s.service" → "k3s".
func stripServiceSuffix(s string) string {
	for _, sfx := range []string{".service", ".scope", ".slice"} {
		s = strings.TrimSuffix(s, sfx)
	}
	return s
}

// ── dmesg events ──────────────────────────────────────────────────────────────

// collectDmesgEvents reads kernel ring buffer entries since 'since'.
func collectDmesgEvents(ctx context.Context, since time.Time) ([]models.TimelineEvent, error) {
	dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// bootTime anchors the monotonic-timestamp fallback below to a real
	// instant. Computed once regardless of which invocation succeeds below —
	// cheap (one /proc/uptime read via the source), and the ISO path ignores
	// it entirely.
	bootTime := time.Now().Add(-time.Duration(systemUptimeSeconds() * float64(time.Second)))

	// C3: dmesg -T's old bracketed ctime format ("[Mon Jan 2 15:04:05 2026]")
	// carries no UTC offset at all — Go's time.Parse silently defaults an
	// offset-less layout to UTC, which is WRONG on any non-UTC host (the
	// text itself is local time) and invisible on a UTC-only test/CI box,
	// where local time IS UTC and the bug produces a coincidentally correct
	// result. --time-format=iso instead prints an explicit offset dmesg
	// computes itself, so the parsed instant is correct regardless of what
	// timezone THIS process happens to be running in. -x decodes
	// facility:level so severity follows the kernel's own rating.
	out, err := runCmd(dCtx, "dmesg", "-x", "--time-format", "iso", "--level=err,warn,crit,emerg,alert")
	if err != nil {
		// Fallback for a dmesg build that supports neither flag (busybox,
		// or a util-linux predating --time-format=iso): the bare, always-
		// supported invocation, which prints raw monotonic offsets with no
		// severity decoding available at all. parseDmesgLine anchors those
		// offsets to bootTime and falls back to the WARN+catastrophe-keyword
		// severity heuristic already used whenever -x's decoding is
		// unavailable. Neither --level nor -x is requested here (both are
		// the same util-linux-only features busybox lacks), so this path can
		// return far more — lower average value — lines before the 500-line
		// cap below is reached: a real, explicit cost of running on a host
		// this limited, not a silently accepted one.
		out, err = runCmd(dCtx, "dmesg")
		if err != nil {
			return nil, err // caller flags "sources unavailable" if journald also failed
		}
	}

	var events []models.TimelineEvent
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		ev := parseDmesgLine(line, since, bootTime)
		if ev != nil {
			events = append(events, *ev)
		}
		if len(events) >= 500 {
			break
		}
	}
	return events, nil
}

// benignKernelErrs are substrings (lowercase) of kernel and early-boot daemon
// messages logged at err level that are normal-by-platform with no operational
// impact — present on every boot of the relevant platform/environment. Kept
// deliberately narrow: each entry must be a message that is benign whenever it
// appears on a booted, running system.
var benignKernelErrs = []string{
	// arm64 / ACPI cloud guests (AWS Nitro, etc.): the kernel has no device-tree
	// root, so it can't build a DT-based PCI host bridge node — PCI is enumerated
	// via ACPI (MCFG) instead. Logged at err at ~0.01s on every such boot.
	"of_root node is null",
	// VMs (VMware, QEMU/KVM) and many physical boards: firmware leaves the PIIX4
	// SMBus controller's base address unset, so the i2c driver can't bind it.
	// Logged at err on every boot of the affected platform; no operational impact
	// on anything dsd diagnoses (it's an unused legacy SMBus, not a real fault).
	"smbus base address uninitialized",
	// Containers (no securityfs mount) and minimal hosts: systemd-nsresourced logs
	// this at err when BPF LSM can't be used because securityfs isn't mounted. BPF
	// LSM is optional and securityfs-absent is normal in a container — not a fault.
	"bpf-lsm support not available",
	// VMs and containers without vsock: systemd-ssh-generator probes for an
	// AF_VSOCK socket at boot and logs err when the kernel lacks the family, then
	// carries on ("ignoring"). One harmless line used to rank as six CRIT incidents.
	"failed to create af_vsock socket",
	// Scaleway instances: the vendor management agent logs unit warnings (metadata
	// service hiccups, restarts) that carry no signal about the host's own health.
	"scaleway-vmagent",
}

// benignKernelErrPairs are benign only when BOTH lowercase substrings appear —
// the second alone ("operation not permitted") is far too generic.
var benignKernelErrPairs = [][2]string{
	// irqbalance in a VM, container or locked-down kernel cannot write
	// /proc/irq/N/smp_affinity and logs "Cannot change IRQ N affinity: Operation
	// not permitted" on every run; nothing actionable, the IRQs stay where they are.
	{"irqbalance", "operation not permitted"},
	// Same message when the journal MESSAGE is matched without its unit prefix.
	{"cannot change irq", "operation not permitted"},
}

// isBenignKernelErr reports whether a lowercased kernel message matches a known
// benign-by-platform err-level pattern (so the timeline shouldn't flag it CRIT).
func isBenignKernelErr(msgLower string) bool {
	for _, b := range benignKernelErrs {
		if strings.Contains(msgLower, b) {
			return true
		}
	}
	for _, p := range benignKernelErrPairs {
		if strings.Contains(msgLower, p[0]) && strings.Contains(msgLower, p[1]) {
			return true
		}
	}
	return false
}

// isCatastropheKernelMsg reports whether a lowercased message contains a
// catastrophe keyword that must always escalate to (or stay) CRIT — shared by
// parseDmesgLine and parseJournalLine so the two paths can't drift out of
// sync. internal-collectors-33-02: parseJournalLine previously had no
// catastrophe check at all, so isBenignKernelErr could downgrade a genuine
// kernel panic/OOM/oops straight to INFO purely because its message also
// happened to contain a benign substring — this must win over that downgrade
// in both parsers, not just in parseDmesgLine's comment.
// "out of memory" catches the kernel OOM killer header ("Out of memory: Killed
// process ..."), which does not contain the literal token "oom".
func isCatastropheKernelMsg(msgLower string) bool {
	return strings.Contains(msgLower, "oom") || strings.Contains(msgLower, "out of memory") ||
		strings.Contains(msgLower, "panic") || strings.Contains(msgLower, "oops") ||
		strings.Contains(msgLower, "bug:")
}

// parseDmesgLine parses one line of dmesg output into a TimelineEvent. Two
// shapes, dispatched on whether the line is bracket-prefixed:
//
//   - No leading '[': the primary `dmesg -x --time-format=iso` shape —
//     "kern  :err   : 2026-08-31T09:15:00.000000+0000 message text". The
//     timestamp carries an explicit UTC offset dmesg computes itself, so the
//     resulting instant is correct regardless of this process's own
//     timezone (C3).
//   - Leading '[': the fallback bare-`dmesg` shape (busybox, or a
//     util-linux predating --time-format=iso) — a raw monotonic offset
//     since boot, "[   123.456789] message text", with no facility:level
//     decoding available. Anchored to bootTime.
func parseDmesgLine(line string, since, bootTime time.Time) *models.TimelineEvent {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "[") {
		return parseDmesgMonotonicLine(trimmed, since, bootTime)
	}
	return parseDmesgISOLine(trimmed, since)
}

// parseDmesgISOLine parses the primary `-x --time-format=iso` shape:
// "kern  :err   : 2026-08-31T09:15:00.000000+0000 message text". The
// facility:level prefix always precedes the timestamp and contains no
// ": " (colon-space) itself, so the first occurrence of that substring in
// the line unambiguously marks the prefix/timestamp boundary.
func parseDmesgISOLine(line string, since time.Time) *models.TimelineEvent {
	prefix, rest, ok := strings.Cut(line, ": ")
	if !ok {
		return nil
	}
	kernLevel := ""
	if fields := strings.SplitN(prefix, ":", 2); len(fields) == 2 {
		kernLevel = strings.TrimSpace(fields[1])
	}
	tsStr, msg, ok := strings.Cut(rest, " ")
	if !ok {
		return nil
	}
	ts, err := time.Parse("2006-01-02T15:04:05.000000-0700", tsStr)
	if err != nil {
		return nil
	}
	return buildDmesgEvent(ts, since, kernLevel, strings.TrimSpace(msg))
}

// parseDmesgMonotonicLine parses the fallback bare-`dmesg` shape: a raw
// monotonic offset since boot, with no facility:level decoding available
// (busybox and similarly minimal dmesg builds don't support -x). Severity
// falls back to the WARN+catastrophe-keyword heuristic buildDmesgEvent
// already applies whenever kernLevel is empty.
func parseDmesgMonotonicLine(line string, since, bootTime time.Time) *models.TimelineEvent {
	end := strings.Index(line, "]")
	if end < 0 {
		return nil
	}
	offsetStr := strings.TrimSpace(line[1:end])
	msg := strings.TrimSpace(line[end+1:])
	// A non-finite or absurd offset would put ts outside the years JSON can encode.
	offsetSec, ok := parseFiniteFloat(offsetStr)
	if !ok || offsetSec > maxDmesgOffsetSec {
		return nil
	}
	ts := bootTime.Add(time.Duration(offsetSec * float64(time.Second)))
	return buildDmesgEvent(ts, since, "", msg)
}

// maxDmesgOffsetSec bounds a dmesg monotonic offset (about 31 years of uptime).
const maxDmesgOffsetSec = 1e9

// buildDmesgEvent applies the severity/window/subsystem logic shared by
// both dmesg shapes to an already-parsed (timestamp, kernLevel, message)
// triple.
func buildDmesgEvent(ts, since time.Time, kernLevel, msg string) *models.TimelineEvent {
	if ts.Before(since) {
		return nil
	}

	// Severity follows the kernel's decoded level: err and above = CRIT, warn = WARN.
	// Generic "error"/"fail" in the text must NOT escalate — the kernel logs many
	// benign warn-level messages containing those words (e.g. "Direct firmware load
	// for regulatory.db failed", which is warn, not an incident). Only a few
	// catastrophe keywords override upward, for the rare case one is logged below err.
	level := "WARN"
	switch kernLevel {
	case "emerg", "alert", "crit", "err":
		level = "CRIT"
	}
	msgLower := strings.ToLower(msg)
	catastrophe := isCatastropheKernelMsg(msgLower)
	if catastrophe {
		level = "CRIT"
	}
	// A few messages the kernel logs at err level are benign-by-platform — present
	// on every boot with zero operational impact. Downgrade so the timeline doesn't
	// cry CRIT on a normal box. internal-collectors-33-02: gated on !catastrophe so
	// the catastrophe keywords above ACTUALLY win, not just in comment — a message
	// that legitimately contains BOTH a catastrophe keyword and a benign substring
	// (e.g. a crafted log line, or coincidental overlap) must stay CRIT, never get
	// silently downgraded to INFO because isBenignKernelErr also happens to match.
	if level == "CRIT" && !catastrophe && isBenignKernelErr(msgLower) {
		level = "INFO"
	}

	// Extract subsystem from first word group: "EXT4-fs (sda1): warning..."
	unit := extractKernelSubsystem(msg)

	msg = truncateMessage(msg)

	return &models.TimelineEvent{
		TimestampUnix: ts.Unix(),
		TimeStr:       ts.Format(tlTimeFmt),
		Source:        "dmesg",
		Level:         level,
		Unit:          unit,
		Message:       msg,
	}
}

// extractKernelSubsystem extracts the subsystem label from a kernel message.
// "EXT4-fs (sda1): warning..." → "EXT4-fs"
// "audit: type=1400..." → "audit"
func extractKernelSubsystem(msg string) string {
	// Common patterns: "SUBSYSTEM:", "SUBSYSTEM (device):", leading all-caps word
	if idx := strings.IndexAny(msg, ":("); idx > 0 && idx < 20 {
		candidate := strings.TrimSpace(msg[:idx])
		if candidate == strings.ToUpper(candidate) || strings.Contains(candidate, "-") {
			return candidate
		}
	}
	fields := strings.Fields(msg)
	if len(fields) > 0 {
		// Strip a trailing colon: a lowercase subsystem like "audit:" falls through
		// the all-caps/hyphen heuristic above to here, and Fields keeps the colon.
		if first := strings.TrimRight(fields[0], ":"); len(first) > 1 {
			return first
		}
	}
	return "kernel"
}

// ── load spikes ───────────────────────────────────────────────────────────────

// collectLoadSpikes reads current load average from /proc/loadavg and
// historical data from sar if available.
func collectLoadSpikes(ctx context.Context, since time.Time) []models.LoadSpike {
	// Always include current load
	var spikes []models.LoadSpike
	if cur := currentLoadSpike(); cur != nil {
		spikes = append(spikes, *cur)
	}

	// Try sar for historical load data
	sarSpikes := collectSarLoad(ctx, since)
	spikes = append(spikes, sarSpikes...)

	return spikes
}

// currentLoadSpike reads /proc/loadavg for the current reading.
func currentLoadSpike() *models.LoadSpike {
	data, err := readFile("/proc/loadavg") // #nosec G304
	if err != nil {
		return nil
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return nil
	}
	now := time.Now()
	l1 := parseFloat(fields[0])
	l5 := parseFloat(fields[1])
	l15 := parseFloat(fields[2])
	return &models.LoadSpike{
		TimestampUnix: now.Unix(),
		TimeStr:       now.Format(tlTimeFmt) + " (now)",
		Load1:         l1,
		Load5:         l5,
		Load15:        l15,
	}
}

// collectSarLoad tries to get historical load data from sar.
// Returns empty if sar is not installed or has no data.
func collectSarLoad(ctx context.Context, since time.Time) []models.LoadSpike {
	sCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// sar -q gives queue length and load average
	out, err := runCmd(sCtx, "sar", "-q", "-s",
		since.Format("15:04:00"))
	if err != nil {
		return nil
	}
	var spikes []models.LoadSpike
	today := time.Now().Format("2006-01-02")
	for _, line := range strings.Split(out, "\n") {
		s := parseSarLoadLine(line, today)
		if s != nil {
			spikes = append(spikes, *s)
		}
	}
	return spikes
}

// parseSarLoadLine parses one sar -q output line.
// Format: "HH:MM:SS  runq-sz  plist-sz  ldavg-1  ldavg-5  ldavg-15  blocked"
func parseSarLoadLine(line, today string) *models.LoadSpike {
	fields := strings.Fields(line)
	// Need at least 6 fields; first field is time HH:MM:SS
	if len(fields) < 6 {
		return nil
	}
	if _, err := time.Parse(tlTimeFmt, fields[0]); err != nil {
		return nil
	}
	l1, ok1 := parseFiniteFloat(fields[3])
	l5, ok5 := parseFiniteFloat(fields[4])
	l15, ok15 := parseFiniteFloat(fields[5])
	if !ok1 || !ok5 || !ok15 {
		return nil
	}
	ts, _ := time.Parse("2006-01-02 15:04:05", today+" "+fields[0])
	return &models.LoadSpike{
		TimestampUnix: ts.Unix(),
		TimeStr:       fields[0],
		Load1:         l1,
		Load5:         l5,
		Load15:        l15,
	}
}

// ── filtering ─────────────────────────────────────────────────────────────────

// filterTopEvents keeps CRIT events plus a sample of WARN/INFO to stay under cap.
// Prioritises CRIT, then most recent WARN entries.
func filterTopEvents(events []models.TimelineEvent, maxEvents int) []models.TimelineEvent {
	var crits, warns []models.TimelineEvent
	for _, e := range events {
		if e.Level == "CRIT" {
			crits = append(crits, e)
		} else {
			warns = append(warns, e)
		}
	}
	result := crits
	remaining := maxEvents - len(crits)
	if remaining > 0 && len(warns) > 0 {
		// Take most recent WARNs
		start := len(warns) - remaining
		if start < 0 {
			start = 0
		}
		result = append(result, warns[start:]...)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].TimestampUnix < result[j].TimestampUnix
	})
	return result
}

// runCmdTimeout is defined in run_cmd.go — used here for getsebool compatibility.
var _ = fmt.Sprintf // ensure fmt is used
