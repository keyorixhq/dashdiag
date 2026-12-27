# Read-only guarantee: static versus observed

## The promise

`dsd` is a diagnostic tool. It is documented as read-only and agentless:
collectors read system state (files under `/proc`, `/sys`, `/etc`, ...) and run
a fixed set of inspection commands. A run does not modify the host, install
anything on it, or open network connections other than the ones an operator
switched on explicitly. dsd writes only its own artifacts (state under
`~/.dsd`, and output paths the operator names).

## How the promise is enforced today (static)

* **Command allowlist.** `execAllowlistContract` (`cmd/execallowlist_contract_test.go`,
  copied into `internal/readonly/allowlist_test.go`) lists every binary dsd may
  run, the read-only argument prefixes, and tokens denied anywhere in argv.
  It is a test-time contract: the production code does not refuse a command at
  run time. Tests compare the contract with the code
  (`TestExecAllowlistCoversEveryStaticCallSite`) and with commands attempted by
  a fuzzed binary (`FuzzCommandAllowlist`).
  The static check resolves a binary name held in a package-level variable or list, a loop
  variable, a parameter (through its same-package callers) or a function result, so
  `ctr` and `containerd-ctr`, which the containerd collector finds by trying a list of names,
  are judged like a literal call. The contract rows for them allow only `version`,
  `namespaces list -q` and `-n <ns> containers list -q`; a synthetic host with a containerd
  socket (`TestContainerdHostExecsAllowlisted` in `internal/readonly`) shows the collector
  issues exactly those and that the observed-exec oracle rejects them without the rows.
  Blind spots of the static scan, listed rather than hidden: a name taken from an element of
  a command slice (`c[0]`, `parts[0]`, `args[0]`), a name that is a method result or comes
  from a closure, string concatenation, the looked-up kubectl/k3s path in the Kubernetes and
  Rancher collectors, a function of a literal (the rpm and dpkg-query resolvers) and the
  fleet and MCP transports. Their number is capped by `maxUnresolvedExecSites` and they are
  logged by the test, so a new unresolvable call fails the test until it is reviewed.
  Variable-named binaries the scan newly sees and the contract does not yet list are in
  `variableNamedGaps` (`cmd/execallowlist_static_test.go`); each needs its own review and
  contract row, and an entry fails as stale once the contract covers it.
* **Write call-site list.** `write_capable_callsites_test.go` keeps a closed
  list of files that may call write-capable functions.
* **Source layer.** Collectors read through `internal/source` (live, recorder,
  replay). Replay serves recorded input only, so a replayed run cannot touch
  the replaying host except through code that bypasses the source layer.
* **End-to-end harness.** `internal/readonly` pins `HOME`, `TMPDIR` and cwd to
  empty directories, fingerprints the trees before and after, denies network
  dials and records exec attempts through `platform.ExecHook`.

All of this reads the code or hooks into Go-level entry points. None of it
sees what the process asks the kernel for.

## What "observed" means

A real run of the built binary is traced with `strace -f` and the trace is
judged by an oracle:

* **Executed programs** (`execve`): each must be an allowlisted binary.
* **Files opened for writing** (`open`/`openat` with `O_WRONLY`, `O_RDWR`,
  `O_CREAT`, `O_TRUNC`, `O_APPEND`) and **`unlink`, `rename`, `mkdir`,
  `rmdir`, `truncate`, `chmod`, `symlink`, `link`**: each target must be inside
  the run's throwaway directory (its `HOME` and `TMPDIR`).
* **`connect`**: refused unless network was explicitly enabled; local
  (`AF_UNIX`) sockets are reported separately from `AF_INET`/`AF_INET6`.
* **`ptrace`**: refused (dsd must not attach to other processes).

`scripts/readonly-observe.sh` runs the traced binary and applies the oracle.
The parser is `scripts/readonly-observe-oracle.awk`. Each finding names the
program that made the call (taken from the last `execve` of that process id),
so a side effect of an allowlisted helper tool can be told apart from dsd's own.

## Static versus observed

| Question | Static | Observed |
| --- | --- | --- |
| Which commands can the code run? | literal call sites vs allowlist | commands actually run |
| Which files can the code touch? | literal read paths vs read roots | files actually opened, with flags |
| Writes outside the temp dir? | call-site list | every write-type syscall |
| Network? | transport hook | every `connect` |
| Bypass via stdlib/cgo/third party | invisible | visible |

The two are complementary: the static side covers code paths a given host never
takes; the observed side covers behaviour the static side cannot see.

## Tooling

* `cmd/readonly_static_extractor_test.go` — lists commands and file paths the
  code and the replay fixtures request; reports `REQUESTED-NOT-ALLOWED` and
  `ALLOWED-NEVER-REQUESTED`. Set `DSD_READONLY_STATIC_OUT=<file>` for the lists.
* `scripts/readonly-observe.sh` — traces `dsd replay` of a golden bundle and a
  live `dsd health`, then runs the oracle. Refuses to run as root (it needs `strace`).
* `scripts/readonly-observe-oracle.awk` — the log parser and oracle. Hand-written
  positive and negative logs live in `testdata/readonly-observe/`; they are
  exercised by `scripts/readonly-observe.sh --selftest` (also run by
  `TestReadonlyObserveSelftest`), which adds a live planted-writer proof when
  strace can trace.

## What the observed run does not cover

* Paths only reachable as root (the script refuses root), or with hardware,
  services or tools absent on the tracing host. Missing programs are not
  executed, so their call sites are not observed.
* A single run is one path through the code; findings are for that host and
  that moment.
* Writes to the throwaway directory are allowed by construction; the oracle
  does not judge their content.
* `strace` records requests, not effects: a write via an already-open
  descriptor passed in from outside, or a `connect` to a local socket, is
  reported but not judged for harm.
* Programs executed by the traced child that are not dsd itself (for example
  a helper started by a tool dsd called) appear in the trace and are judged
  by the same allowlist.

## What each oracle does not verify

* **Static extractor:** run-time-built binaries and paths (counted, not
  judged); the read roots are a coarse policy, not a per-file allowlist (none
  exists); fixture bundles can contain commands recorded by older builds.
* **Observed oracle:** only the syscalls in its trace set; reads; content;
  anything on code paths the traced host did not take. A write-type call is
  judged by its path, so a write to a path inside the throwaway directory is
  always accepted.
