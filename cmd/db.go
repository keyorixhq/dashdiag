package cmd

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/dashdiag/internal/analysis"
	"github.com/keyorixhq/dashdiag/internal/collectors"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/output"
	"github.com/keyorixhq/dashdiag/internal/platform"
	"github.com/keyorixhq/dashdiag/internal/render"
	"github.com/keyorixhq/dashdiag/internal/runner"
)

func init() {
	rootCmd.AddCommand(dbCmd)
}

var dbCmd = &cobra.Command{
	Use:   "db",
	Short: "Database health — local PostgreSQL, MySQL/MariaDB, and Redis/Valkey servers",
	Long: `Database health for the engines running on this host.

Detects local PostgreSQL, MySQL/MariaDB, and Redis/Valkey servers (by their unix
socket / PING) and reports liveness plus connection-saturation, memory-pressure,
and replication health. Metric depth depends on access: run as root (or a
socket-auth DB account) for the full picture.`,
	RunE: runDB,
}

func runDB(cmd *cobra.Command, _ []string) error {
	var cols []runner.Collector
	running := map[string]bool{}
	if collectors.PostgresAvailable() {
		cols = append(cols, collectors.NewPostgresCollector())
		running["PostgreSQL"] = true
	}
	if collectors.MySQLAvailable() {
		cols = append(cols, collectors.NewMySQLCollector())
		running["MySQL/MariaDB"] = true
	}
	if collectors.RedisAvailable() {
		cols = append(cols, collectors.NewRedisCollector())
		running["Redis/Valkey"] = true
	}
	stopped := collectors.InstalledStoppedDBs(running)
	if collectors.MemcachedAvailable() {
		cols = append(cols, collectors.NewMemcachedCollector())
	}
	if collectors.MongoDBAvailable() {
		cols = append(cols, collectors.NewMongoDBCollector())
	}
	if len(cols) == 0 {
		if jsonOut, _ := cmd.Flags().GetBool("json"); jsonOut {
			return outputJSON(os.Stdout, map[string]any{"stopped": stoppedDBsJSON(stopped)})
		}
		if len(stopped) > 0 {
			printStoppedDBs(stopped)
			return nil
		}
		fmt.Fprintln(os.Stdout, "\n🗄️  Database\n  No local database server detected (PostgreSQL, MySQL/MariaDB, Redis, Memcached, or MongoDB).")
		return nil
	}

	return runDiagnostic(cmd, diagnostic{
		label:   "Database health",
		timeout: 10 * time.Second,
		cols:    cols,
		jsonValue: func(r []runner.Result) (any, error) {
			out := map[string]any{}
			for _, res := range r {
				switch v := res.Data.(type) {
				case *models.PostgresInfo:
					out["postgres"] = v
				case *models.MySQLInfo:
					out["mysql"] = v
				case *models.RedisInfo:
					out["redis"] = v
				case *models.MemcachedInfo:
					out["memcached"] = v
				case *models.MongoDBInfo:
					out["mongodb"] = v
				}
			}
			return out, nil
		},
		render: func(r []runner.Result, mode output.OutputMode, _ time.Duration) error {
			printDB(r, mode)
			printStoppedDBs(stopped)
			return nil
		},
	})
}

// stoppedDBsJSON is never nil, so --json prints [] rather than null.
func stoppedDBsJSON(stopped []collectors.StoppedDB) []map[string]string {
	out := make([]map[string]string, 0, len(stopped))
	for _, d := range stopped {
		out = append(out, map[string]string{"engine": d.Engine, "evidence": d.Evidence})
	}
	return out
}

// printStoppedDBs lists database servers that are installed but not running, so a
// stopped server is not reported as "no database on this host".
func printStoppedDBs(stopped []collectors.StoppedDB) {
	if len(stopped) == 0 {
		return
	}
	fmt.Fprintln(os.Stdout, "\n🗄️  Database")
	for _, d := range stopped {
		fmt.Fprintf(os.Stdout, "  %s installed but not running (%s) — no listening socket; start the service if it should be up\n",
			d.Engine, output.SanitizeControl(d.Evidence))
	}
}

func printDB(results []runner.Result, mode output.OutputMode) {
	for _, res := range results {
		switch v := res.Data.(type) {
		case *models.PostgresInfo:
			printPostgresState(v, mode)
		case *models.MySQLInfo:
			printMySQLState(v, mode)
		case *models.RedisInfo:
			printRedisState(v, mode)
		case *models.MemcachedInfo:
			printMemcachedState(v, mode)
		case *models.MongoDBInfo:
			printMongoState(v, mode)
		}
	}

	// Verdict from the SAME heuristics dsd health uses — no drift between surfaces.
	ctrCtx := platform.DetectContainerContext()
	cloudEnv := platform.DetectCloudEnvironment()
	insights := analysis.ApplyThresholds(results, analysis.DefaultThresholds(cloudEnv), cloudEnv, ctrCtx)
	printDBVerdict(insights, mode, render.Verdict(results, insights))
}

func printPostgresState(p *models.PostgresInfo, mode output.OutputMode) {
	if !p.Detected {
		return
	}
	fmt.Fprintf(os.Stdout, "\n🐘 PostgreSQL %s\n", p.ServerVersion)
	if p.Accepting {
		fmt.Fprintf(os.Stdout, "  %s accepting connections\n", asciiOr("ok", iconOK, mode))
	} else {
		fmt.Fprintf(os.Stdout, "  %s NOT accepting — %s\n", asciiOr("fail", iconFail, mode), output.SanitizeControl(p.AcceptReason))
	}
	if p.MetricsRead {
		fmt.Fprintf(os.Stdout, "  Connections: %d / %d\n", p.ActiveConns, p.MaxConnections)
		if p.IdleInTxn > 0 {
			fmt.Fprintf(os.Stdout, "  Idle in transaction: %d\n", p.IdleInTxn)
		}
		fmt.Fprintf(os.Stdout, "  Role: %s\n", roleOrPrimary(p.InRecovery, p.ReplayLagSec))
	} else {
		fmt.Fprintln(os.Stdout, "  (metrics unavailable — run as root or the postgres user)")
	}
}

func printMySQLState(m *models.MySQLInfo, mode output.OutputMode) {
	if !m.Detected {
		return
	}
	name := m.Flavor
	if name == "" {
		name = "MySQL"
	}
	fmt.Fprintf(os.Stdout, "\n🐬 %s %s\n", output.SanitizeControl(name), output.SanitizeControl(m.Version))
	if m.MetricsRead {
		fmt.Fprintf(os.Stdout, "  %s reachable\n", asciiOr("ok", iconOK, mode))
		fmt.Fprintf(os.Stdout, "  Connections: %d / %d\n", m.ThreadsConnected, m.MaxConnections)
		if m.IsReplica {
			fmt.Fprintf(os.Stdout, "  Role: replica (%ds behind)\n", m.SecondsBehind)
		} else {
			fmt.Fprintln(os.Stdout, "  Role: primary")
		}
	} else {
		fmt.Fprintf(os.Stdout, "  %s reachable; metrics unavailable (run as root)\n", asciiOr("ok", iconOK, mode))
	}
}

func printRedisState(r *models.RedisInfo, mode output.OutputMode) {
	if !r.Detected {
		return
	}
	// r.Version comes straight from the Redis INFO reply on the
	// attacker-reachable service at 127.0.0.1:6379 — no privilege is required
	// to bind that port before the real redis-server starts (cmd-03-05, same
	// class as internal-collectors-21-01).
	fmt.Fprintf(os.Stdout, "\n🟥 Redis %s\n", output.SanitizeControl(r.Version))
	fmt.Fprintf(os.Stdout, "  %s answered PING\n", asciiOr("ok", iconOK, mode))
	if r.MetricsRead {
		if r.MaxMemoryBytes > 0 {
			fmt.Fprintf(os.Stdout, "  Memory: %.0f%% of %s (%s)\n",
				float64(r.UsedMemoryBytes)/float64(r.MaxMemoryBytes)*100, humanBytes(r.MaxMemoryBytes), output.SanitizeControl(r.MaxMemoryPolicy))
		} else {
			fmt.Fprintf(os.Stdout, "  Memory: %s (no maxmemory limit)\n", humanBytes(r.UsedMemoryBytes))
		}
		fmt.Fprintf(os.Stdout, "  Role: %s · clients: %d\n", output.SanitizeControl(orDefault(r.Role, "master")), r.ConnectedClients)
	} else {
		fmt.Fprintln(os.Stdout, "  (metrics unavailable — install redis-cli / check auth)")
	}
}

func printMemcachedState(m *models.MemcachedInfo, mode output.OutputMode) {
	if !m.Detected {
		return
	}
	// m.Version comes straight from the Memcached "version" command reply on
	// the attacker-reachable service at 127.0.0.1:11211 — no privilege is
	// required to bind that port before the real memcached starts (cmd-03-05,
	// same class as internal-collectors-21-01).
	fmt.Fprintf(os.Stdout, "\n🧊 Memcached %s\n", output.SanitizeControl(m.Version))
	fmt.Fprintf(os.Stdout, "  %s answering\n", asciiOr("ok", iconOK, mode))
	if m.MetricsRead {
		if m.LimitMaxBytes > 0 {
			fmt.Fprintf(os.Stdout, "  Memory: %.0f%% of %s\n",
				float64(m.UsedBytes)/float64(m.LimitMaxBytes)*100, humanBytes(m.LimitMaxBytes))
		}
		fmt.Fprintf(os.Stdout, "  Items: %d · connections: %d", m.CurrItems, m.CurrConnections)
		if m.MaxConnections > 0 {
			fmt.Fprintf(os.Stdout, "/%d", m.MaxConnections)
		}
		fmt.Fprintln(os.Stdout)
	} else {
		fmt.Fprintln(os.Stdout, "  (stats unavailable)")
	}
}

func printMongoState(m *models.MongoDBInfo, mode output.OutputMode) {
	if !m.Detected {
		return
	}
	// m.Version comes straight from the mongo shell's db.version() result on
	// the attacker-reachable service at 127.0.0.1:27017 — no privilege is
	// required to bind that port before the real mongod starts (Finding:
	// internal-collectors-21-01).
	fmt.Fprintf(os.Stdout, "\n🍃 MongoDB %s\n", output.SanitizeControl(m.Version))
	if m.MetricsRead {
		fmt.Fprintf(os.Stdout, "  %s reachable\n", asciiOr("ok", iconOK, mode))
		if m.IsReplicaSet {
			primary := "no PRIMARY"
			if m.HasPrimary {
				primary = "has PRIMARY"
			}
			fmt.Fprintf(os.Stdout, "  Replica set %q: %d members, %s", m.ReplicaSetName, m.Members, primary)
			if m.DownMembers > 0 {
				fmt.Fprintf(os.Stdout, ", %d down", m.DownMembers)
			}
			fmt.Fprintln(os.Stdout)
		} else {
			fmt.Fprintln(os.Stdout, "  Standalone (not a replica set)")
		}
		fmt.Fprintf(os.Stdout, "  Connections: %d / %d\n", m.ConnCurrent, m.ConnCurrent+m.ConnAvailable)
	} else {
		fmt.Fprintf(os.Stdout, "  %s reachable; metrics unavailable (auth?)\n", asciiOr("ok", iconOK, mode))
	}
}

func printDBVerdict(insights []models.Insight, mode output.OutputMode, v render.VerdictInfo) {
	crit, warn := 0, 0
	for _, in := range insights {
		switch in.Level {
		case "CRIT":
			crit++
		case "WARN":
			warn++
		}
	}
	fmt.Fprintln(os.Stdout)
	for _, in := range insights {
		icon := asciiOr("info", "•", mode)
		switch in.Level {
		case "CRIT":
			icon = asciiOr("fail", iconFail, mode)
		case "WARN":
			icon = asciiOr("warn", "⚠️", mode)
		}
		fmt.Fprintf(os.Stdout, "  %s %s\n", icon, output.SanitizeControl(in.Message))
	}
	switch {
	case crit > 0:
		fmt.Fprintf(os.Stdout, "%s %d database issue(s) found\n", asciiOr("fail", iconFail, mode), crit+warn)
	case warn > 0:
		fmt.Fprintf(os.Stdout, "%s %d database concern(s) found\n", asciiOr("warn", "⚠️", mode), warn)
	default:
		level, text := v.SubcommandSummary("Databases")
		icon := asciiOr("ok", iconOK, mode)
		if level != "ok" {
			icon = asciiOr("warn", "⚠️", mode)
		}
		fmt.Fprintf(os.Stdout, "%s %s\n", icon, text)
	}
}

func roleOrPrimary(inRecovery bool, lag float64) string {
	if inRecovery {
		return fmt.Sprintf("replica (%.0fs replay lag)", lag)
	}
	return "primary"
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// humanBytes renders a byte count compactly (KB/MB/GB, base 1024).
func humanBytes(b int64) string {
	const k = 1024
	switch {
	case b >= k*k*k:
		return fmt.Sprintf("%.1f GB", float64(b)/(k*k*k))
	case b >= k*k:
		return fmt.Sprintf("%.0f MB", float64(b)/(k*k))
	case b >= k:
		return fmt.Sprintf("%.0f KB", float64(b)/k)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
