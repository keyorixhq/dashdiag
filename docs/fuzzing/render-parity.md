# Render parity: the facts every output format must carry

One run (collector results plus insights) is rendered by several formats. A
reader or a machine consumer of any one of them must be able to rely on the
same facts. This page lists those facts, says which format carries which, and
names what is absent on purpose. The test-only oracle that enforces it lives in
`cmd/render_parity_*_test.go`.

## Formats in scope

| Format | Entry point | Shape the extractor reads |
|---|---|---|
| JSON | `render.RenderJSON` / `BuildJSONOutput` | decoded with `encoding/json` |
| Decode text | `render.RenderReportText` | `VERDICT:` line, `[LEVEL] check: message` lines |
| Markdown report | `render.BuildMarkdownReport` | Summary lines, `### icon LEVEL — [check](url)`, `\| [check](url) \| status \|` rows |
| HTML report | `render.BuildHTMLReport` | tolerant tag walk: badge, chips, `.issue` blocks, table rows |
| Share text | `render.RenderShareText` | `Verdict:` line, `[LEVEL] slug — message` lines, omitted-count line |
| Prometheus | `render.PrometheusMetrics` | `dsd_health_status`, `dsd_check_status{check=...}` |
| Nagios line | `render.NagiosLine` | status word, counts, check list, exit code |

## Facts

| Fact | Definition |
|---|---|
| verdict | `OK`, `WARN` or `CRIT`: worst of CRIT/WARN; an errored collector or an unverified insight (not needs-root) floors at WARN |
| exit code | 0 / 1 / 2 for OK / WARN / CRIT. A function of the verdict only |
| counts | number of CRIT, WARN and INFO insights |
| insights | multiset of (level, check) for every CRIT, WARN and INFO insight |
| check status | per collector: worst insight level of that collector, `OK` when none |
| host | hostname of the run, where the format has one |

## Which format carries what

`yes` = must equal the model. `-` = intentionally absent.

| Fact | JSON | Decode text | Markdown | HTML | Share text | Prometheus | Nagios |
|---|---|---|---|---|---|---|---|
| verdict | yes | yes | yes (worded) | yes (badge) | yes | yes (0/1/2) | yes (word) |
| exit code | - | - | - | - | - | - | yes (returned) |
| CRIT/WARN counts | yes | yes | yes | yes | yes | - | distinct checks only |
| INFO count | yes | yes | - | yes | - | - | - |
| insights (level, check) | yes | yes | yes | yes | yes, check as catalog slug; capped, see below | - | CRIT/WARN check names only |
| check status | yes (`ERROR` too) | - | yes (snapshot status) | yes (snapshot status) | - | yes (0/1/2, floored) | - |
| host | yes | yes | yes | yes | yes | - | - |

Intentional differences:

- JSON reports an errored collector as `ERROR`; the snapshot-based formats
  (Markdown, HTML) show the INFO level of its disclosure insight.
- Prometheus floors an unverified or errored check at 1 in the per-check series
  (the same floor the verdict applies) so a check status can read higher than
  its worst insight.
- Check names are rewritten per format: share text uses the catalog slug,
  Prometheus a lowercase label, Nagios replaces `|`. The oracle compares the
  rewritten form of the model name.
- Subsystem-qualified insights (`Network/DNS`) attach to their base collector
  in the snapshot-based formats and Prometheus.
- A collector whose name continues another's after a space (`DNS` and
  `DNS resolver`) owns its insights, the disclosure of an errored run included:
  JSON attaches an insight to the exact name, else the longest name that
  qualifies it, so it never changes the status of the shorter collector
  (`TestRenderParityCollectorNamedByLongerName`).
- Markdown and share text escape or strip control characters; the oracle
  compares against the sanitized model text.
- JSON hostname comes from the platform identity, the snapshot formats from the
  snapshot; the oracle sets both to the same value.

## Truncation and paging

Share text caps findings (`maxShareTextFindings`) and the not-checked list. A
cap is allowed only if (a) findings are listed worst-first, (b) an
`omitted` line states the exact number dropped, and (c) a CRIT is never among
the dropped ones while any lower level is shown. The oracle checks all three.
No other format caps insights.

## What the oracle does not verify

- Message text beyond the level and check name (only sanitization-stable
  substrings are compared in formats that carry the message).
- Layout, colour, emoji, ordering inside a level, or wording of coverage lines
  (covered by the `coverage_*` tests in `internal/render`).
- Terminal modes (`ModeHuman`, `ModePlain`, TUI), YAML, SARIF, JUnit: the
  repository has no SARIF or JUnit renderer; YAML is the JSON document
  re-encoded and is only covered through JSON.
- Real replayed bundles: the golden source is the YAML fixtures in `fixtures/`,
  decoded the way `dsd mock` does. Raw capture tarballs need the replay
  pipeline and are covered by `scripts/check-replay-fidelity.sh`.
- That a collector produced the right insights: the oracle starts from the
  insight list.
