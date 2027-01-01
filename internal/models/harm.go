package models

// HarmContext is evidence from other collectors that the analysis pre-scan
// threads into the CPU, memory and swap results, so those checks can judge
// whether anything suffers, not only how much is in use. It is never saved
// (json:"-" on every field that holds it): it is rebuilt from the other
// collectors' results on every analysis, live or replay.
//
// Every "Known" flag is false unless the value was actually read this run. A
// check may lower a level only on Known evidence; unknown keeps today's level.
type HarmContext struct {
	// PSI (/proc/pressure). CPUPSIKnown / MemPSIKnown are false when PSI is off,
	// the Pressure collector did not run (macOS, old kernels, an old bundle) or
	// that file could not be read.
	CPUPSIKnown bool
	CPUSome     PSILine
	MemPSIKnown bool
	MemSome     PSILine
	MemFull     PSILine

	// OOMKnown: the OOM collector read the kernel log and the count is complete.
	OOMKnown   bool
	OOMLast24h int

	// PagingKnown: the swap in/out rate was measured over the sample.
	// PagesPerSec is the larger of pages in and pages out per second.
	PagingKnown bool
	PagesPerSec float64

	// MemKnown: /proc/meminfo was read. MemUsedPct is (MemTotal - MemAvailable)
	// / MemTotal, the same figure the Memory check scores.
	MemKnown   bool
	MemUsedPct float64

	// TopRSS is the processes holding the most resident memory, from the
	// process scan that already runs (ProcessInfo.Tracked): names only, never
	// command lines. Nil when the scan did not produce them.
	TopRSS []TrackedProcess
}
