//go:build linux

package collectors

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func TestIsPVEHost(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutStat("/usr/bin/pvedaemon", source.FileMeta{})
	})
	if !IsPVEHost() {
		t.Error("expected IsPVEHost true when /usr/bin/pvedaemon exists")
	}
}

func TestIsPVEHost_NotPVE(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {})
	if IsPVEHost() {
		t.Error("expected IsPVEHost false when pvedaemon is absent")
	}
}

func TestPVECollectorIdentity(t *testing.T) {
	t.Parallel()
	c := NewPVECollector()
	if c.Name() != "PVE" {
		t.Errorf("Name() = %q, want PVE", c.Name())
	}
	if c.Timeout() <= 0 {
		t.Error("Timeout() must be positive")
	}
}

func TestPVECollector_Collect_NotPVEHost(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {})
	got, err := NewPVECollector().Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	info := got.(*models.PVEInfo)
	if info.IsPVE {
		t.Error("expected IsPVE=false when pvedaemon absent")
	}
}

// TestPVECollector_Collect_FullHappyPath drives the entire root-path Collect()
// sequence (pvedaemon present, os.Getuid()==0 — true under the Docker test
// container's default root user) end to end against fixture pvesh output.
func TestPVECollector_Collect_FullHappyPath(t *testing.T) {
	swapGetuid(t, 0) // pvesh requires root; CI runs non-root
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutStat("/usr/bin/pvedaemon", source.FileMeta{})
		b.PutFile("/proc/sys/kernel/osrelease", []byte("6.8.4-3-pve\n"))
		b.PutCmd("pveversion", []string{"-v"}, "pve-manager: 8.2.2 (running version: 8.2.2/abc)\n", 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/status", "--output-format", "json"},
			`{"cpu":0.15,"uptime":123456}`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/subscription", "--output-format", "json"},
			`{"status":"active","level":"c","product":"Proxmox VE Community"}`, 0)
		b.PutCmd("pvesh", []string{"get", "/cluster/status", "--output-format", "json"},
			`[{"type":"cluster","name":"pve-cluster","quorate":1},{"type":"node","name":"pve01","online":1,"pve_version":"8.2.2"}]`, 0)
		b.PutCmd("pvesh", []string{"get", "/cluster/ha/status/current", "--output-format", "json"},
			`[{"id":"quorum","type":"quorum","status":"OK"}]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/storage", "--output-format", "json"},
			`[{"storage":"local","type":"dir","used":1000000000,"total":2000000000,"active":1}]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/qemu", "--output-format", "json"},
			`[{"vmid":100,"name":"web","status":"running","cpus":2,"maxmem":2147483648}]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/lxc", "--output-format", "json"},
			`[]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/qemu/100/snapshot", "--output-format", "json"},
			`[{"name":"current"}]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/tasks", "--output-format", "json", "--typefilter", "vzdump", "--limit", "200"},
			`[]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/tasks", "--limit", "100", "--output-format", "json"},
			`[]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/network", "--output-format", "json"},
			`[{"iface":"vmbr0","type":"bridge","active":1,"bridge_ports":"eno1"}]`, 0)
		b.PutFile("/proc/cpuinfo", []byte("physical id\t: 0\ncore id\t\t: 0\n"))
		b.PutFile("/proc/meminfo", []byte("MemTotal:       16777216 kB\n"))
	})

	got, err := NewPVECollector().Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	info := got.(*models.PVEInfo)
	if !info.IsPVE {
		t.Fatal("expected IsPVE=true")
	}
	if info.NeedsRoot {
		t.Error("expected NeedsRoot=false when running as root")
	}
	if info.PVEVersion != "8.2.2" {
		t.Errorf("PVEVersion = %q, want 8.2.2", info.PVEVersion)
	}
	if info.KernelVersion != "6.8.4-3-pve" {
		t.Errorf("KernelVersion = %q, want 6.8.4-3-pve", info.KernelVersion)
	}
	if !info.APIReachable {
		t.Error("expected APIReachable=true")
	}
	if info.ClusterName != "pve-cluster" || !info.QuorumOK {
		t.Errorf("cluster = %q quorum=%v, want pve-cluster/true", info.ClusterName, info.QuorumOK)
	}
	if len(info.Nodes) != 1 || info.Nodes[0].Name != "pve01" {
		t.Errorf("Nodes = %+v", info.Nodes)
	}
	if !info.HAFencingOK || !info.HAVerified {
		t.Errorf("HA = ok=%v verified=%v, want true/true", info.HAFencingOK, info.HAVerified)
	}
	if len(info.Storages) != 1 || info.Storages[0].Name != "local" {
		t.Errorf("Storages = %+v", info.Storages)
	}
	if !info.StoragesVerified {
		t.Error("expected StoragesVerified=true")
	}
	if len(info.Guests) != 1 || info.RunningCount != 1 {
		t.Errorf("Guests = %+v running=%d", info.Guests, info.RunningCount)
	}
	if info.TotalVCPUs != 2 {
		t.Errorf("TotalVCPUs = %d, want 2", info.TotalVCPUs)
	}
	if info.PhysicalCores != 1 {
		t.Errorf("PhysicalCores = %d, want 1", info.PhysicalCores)
	}
	if info.HostMemGB <= 0 {
		t.Error("expected HostMemGB > 0")
	}
	if !info.TasksVerified {
		t.Error("expected TasksVerified=true")
	}
	if len(info.Bridges) != 1 || info.Bridges[0].Name != "vmbr0" || !info.Bridges[0].HasUplink {
		t.Errorf("Bridges = %+v", info.Bridges)
	}
}

// TestPVECollector_Collect_NeedsRootOrRootHappyPath exercises Collect's
// os.Getuid() branch. os.Getuid() has no injectable seam in this file (like
// TestCollectPostgresMetrics_NonRootPsqlPath elsewhere in this package), so
// whichever branch actually fires depends on the real euid of the test
// process — root inside the golang:1.26 container (falls through to the full
// pvesh sequence, covered by TestPVECollector_Collect_FullHappyPath already),
// non-root on a typical local run (NeedsRoot=true, file-only subscription
// path). Both outcomes are seeded and accepted here so the test passes in
// either environment while still asserting SOMETHING meaningful for whichever
// branch actually executes.
func TestPVECollector_Collect_NeedsRootOrRootHappyPath(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutStat("/usr/bin/pvedaemon", source.FileMeta{})
		b.PutFile("/proc/sys/kernel/osrelease", []byte("6.8.4-3-pve\n"))
		b.PutCmd("pveversion", []string{"-v"}, "pve-manager: 8.2.2 (running version: 8.2.2/abc)\n", 0)
		b.PutFile("/etc/apt/auth.conf.d/pve.conf", []byte("login user\n"))
		// Root-path fixtures, only consumed if euid==0.
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/status", "--output-format", "json"},
			`{"cpu":0.1,"uptime":100}`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/subscription", "--output-format", "json"},
			`{"status":"active","level":"c","product":"Proxmox VE Community"}`, 0)
		b.PutCmd("pvesh", []string{"get", "/cluster/status", "--output-format", "json"}, `[]`, 0)
		b.PutCmd("pvesh", []string{"get", "/cluster/ha/status/current", "--output-format", "json"}, `[]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/storage", "--output-format", "json"}, `[]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/qemu", "--output-format", "json"}, `[]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/lxc", "--output-format", "json"}, `[]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/tasks", "--output-format", "json", "--typefilter", "vzdump", "--limit", "200"}, `[]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/tasks", "--limit", "100", "--output-format", "json"}, `[]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/network", "--output-format", "json"}, `[]`, 0)
		b.PutFile("/proc/cpuinfo", []byte("physical id\t: 0\ncore id\t\t: 0\n"))
		b.PutFile("/proc/meminfo", []byte("MemTotal:       16777216 kB\n"))
	})

	got, err := NewPVECollector().Collect(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	info := got.(*models.PVEInfo)
	if !info.IsPVE {
		t.Fatal("expected IsPVE=true")
	}
	if info.NeedsRoot {
		// Non-root branch: only PVEVersion/KernelVersion/file-based
		// Subscription are populated; the pvesh-gated fields stay zero.
		if info.Subscription.Status != "unverified" {
			t.Errorf("non-root Subscription = %+v, want unverified (file fallback)", info.Subscription)
		}
		if info.APIReachable {
			t.Error("non-root path must not have called pvesh at all")
		}
	} else {
		// Root branch: the full pvesh sequence ran.
		if info.Subscription.Status != "active" {
			t.Errorf("root Subscription = %+v, want active", info.Subscription)
		}
	}
}

func TestCollectPVEVersion(t *testing.T) {
	cases := []struct {
		name string
		seed func(b *source.Bundle)
		want string
	}{
		{
			name: "verbose colon form",
			seed: func(b *source.Bundle) {
				b.PutCmd("pveversion", []string{"-v"}, "pve-manager: 8.2.2 (running version: 8.2.2/abc)\n", 0)
			},
			want: "8.2.2",
		},
		{
			name: "plain slash form fallback",
			seed: func(b *source.Bundle) {
				b.PutCmdNotFound("pveversion", []string{"-v"})
				b.PutCmd("pveversion", nil, "pve-manager/7.4-3/0d5b8f3 (running kernel: 6.8.4-3-pve)\n", 0)
			},
			want: "7.4-3",
		},
		{
			name: "both fail",
			seed: func(b *source.Bundle) {
				b.PutCmdNotFound("pveversion", []string{"-v"})
				b.PutCmdNotFound("pveversion", nil)
			},
			want: "",
		},
		{
			// pveversion -v succeeds (err==nil) but returns whitespace-only
			// output — a distinct trigger for the fallback from a genuine
			// command error, guarding the `strings.TrimSpace(out) == ""` half
			// of the OR condition.
			name: "verbose form succeeds but blank, falls back to plain",
			seed: func(b *source.Bundle) {
				b.PutCmd("pveversion", []string{"-v"}, "   \n", 0)
				b.PutCmd("pveversion", nil, "pve-manager/8.1.0/abc (running kernel: 6.5.0-pve)\n", 0)
			},
			want: "8.1.0",
		},
		{
			// The verbose form succeeds with real output, but none of its
			// lines carry the pve-manager prefix — must fall through the
			// scan loop to the final `return ""`, not the fallback command.
			name: "verbose form has no pve-manager line",
			seed: func(b *source.Bundle) {
				b.PutCmd("pveversion", []string{"-v"}, "proxmox-ve: 8.2.0 (running kernel: 6.8.4-3-pve)\n", 0)
			},
			want: "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withFixtureSource(t, c.seed)
			if got := collectPVEVersion(context.Background()); got != c.want {
				t.Errorf("collectPVEVersion() = %q, want %q", got, c.want)
			}
		})
	}
}

func TestCollectKernelVersion(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/proc/sys/kernel/osrelease", []byte("6.8.4-3-pve\n"))
	})
	if got := collectKernelVersion(); got != "6.8.4-3-pve" {
		t.Errorf("collectKernelVersion() = %q, want 6.8.4-3-pve", got)
	}
}

func TestCollectKernelVersion_Unreadable(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {})
	if got := collectKernelVersion(); got != "" {
		t.Errorf("collectKernelVersion() = %q, want empty", got)
	}
}

func TestCollectPVENodeStatus(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/status", "--output-format", "json"},
			`{"cpu":0.42,"uptime":86400}`, 0)
	})
	cpu, uptime := collectPVENodeStatus(context.Background())
	if cpu != 42 {
		t.Errorf("cpu = %v, want 42", cpu)
	}
	if uptime != 86400 {
		t.Errorf("uptime = %d, want 86400", uptime)
	}
}

func TestCollectPVENodeStatus_Error(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("pvesh", []string{"get", "/nodes/localhost/status", "--output-format", "json"})
	})
	cpu, uptime := collectPVENodeStatus(context.Background())
	if cpu != 0 || uptime != 0 {
		t.Errorf("expected zero values on error, got cpu=%v uptime=%d", cpu, uptime)
	}
}

func TestCollectPVENodeStatus_BadJSON(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/status", "--output-format", "json"},
			"not json", 0)
	})
	cpu, uptime := collectPVENodeStatus(context.Background())
	if cpu != 0 || uptime != 0 {
		t.Errorf("expected zero values on bad JSON, got cpu=%v uptime=%d", cpu, uptime)
	}
}

func TestCollectPVESubscription(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/subscription", "--output-format", "json"},
			`{"status":"active","level":"c","product":"Proxmox VE Community"}`, 0)
	})
	got := collectPVESubscription(context.Background())
	want := models.PVESubscription{Status: "active", Level: "c", Product: "Proxmox VE Community"}
	if got != want {
		t.Errorf("collectPVESubscription() = %+v, want %+v", got, want)
	}
}

// TestCollectPVESubscription_BadJSONFallsBackToFile guards the second fallback
// trigger, distinct from a command error: pvesh succeeds (err==nil) but
// returns output that fails to unmarshal, which must also fall back to the
// file-based reader rather than returning a zero-value PVESubscription.
func TestCollectPVESubscription_BadJSONFallsBackToFile(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/subscription", "--output-format", "json"},
			"not valid json", 0)
		b.PutFile("/etc/apt/auth.conf.d/pve.conf", []byte("login user\n"))
	})
	got := collectPVESubscription(context.Background())
	if got.Status != "unverified" {
		t.Errorf("Status = %q, want unverified (file-fallback path after bad JSON)", got.Status)
	}
}

func TestCollectPVESubscription_FallsBackToFile(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("pvesh", []string{"get", "/nodes/localhost/subscription", "--output-format", "json"})
		b.PutFile("/etc/apt/auth.conf.d/pve.conf", []byte("login user\n"))
	})
	got := collectPVESubscription(context.Background())
	if got.Status != "unverified" {
		t.Errorf("Status = %q, want unverified", got.Status)
	}
}

func TestCollectPVESubscriptionFile(t *testing.T) {
	cases := []struct {
		name string
		seed func(b *source.Bundle)
		want string
	}{
		{"missing file", func(b *source.Bundle) {}, "notfound"},
		{"login key present", func(b *source.Bundle) {
			b.PutFile("/etc/apt/auth.conf.d/pve.conf", []byte("login user\npassword secret\n"))
		}, "unverified"},
		{"file present no login", func(b *source.Bundle) {
			b.PutFile("/etc/apt/auth.conf.d/pve.conf", []byte("# empty\n"))
		}, "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withFixtureSource(t, c.seed)
			if got := collectPVESubscriptionFile(); got.Status != c.want {
				t.Errorf("Status = %q, want %q", got.Status, c.want)
			}
		})
	}
}

func TestCollectPVECluster_Happy(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/cluster/status", "--output-format", "json"},
			`[{"type":"cluster","name":"prod-cluster","quorate":1},{"type":"node","name":"node-a","online":1,"pve_version":"8.2.2"},{"type":"node","name":"node-b","online":0,"pve_version":"8.2.2"}]`, 0)
	})
	name, quorumOK, nodes, reachable := collectPVECluster(context.Background())
	if name != "prod-cluster" || !quorumOK || !reachable {
		t.Errorf("name=%q quorum=%v reachable=%v", name, quorumOK, reachable)
	}
	if len(nodes) != 2 || nodes[1].Online {
		t.Errorf("nodes = %+v", nodes)
	}
}

func TestCollectPVECluster_NotQuorate(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/cluster/status", "--output-format", "json"},
			`[{"type":"cluster","name":"prod-cluster","quorate":0}]`, 0)
	})
	_, quorumOK, _, reachable := collectPVECluster(context.Background())
	if quorumOK || !reachable {
		t.Errorf("quorum=%v reachable=%v, want false/true", quorumOK, reachable)
	}
}

func TestCollectPVECluster_Unreachable(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("pvesh", []string{"get", "/cluster/status", "--output-format", "json"})
	})
	name, quorumOK, nodes, reachable := collectPVECluster(context.Background())
	if name != "" || quorumOK || nodes != nil || reachable {
		t.Errorf("expected zero values, got name=%q quorum=%v nodes=%v reachable=%v", name, quorumOK, nodes, reachable)
	}
}

func TestCollectPVECluster_BadJSON(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/cluster/status", "--output-format", "json"}, "garbage", 0)
	})
	_, _, _, reachable := collectPVECluster(context.Background())
	if reachable {
		t.Error("expected reachable=false on unparseable body")
	}
}

func TestCollectPVEHAFencing_NoHAConfigured(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/cluster/ha/status/current", "--output-format", "json"},
			`[{"id":"quorum","type":"quorum","status":"OK"}]`, 0)
	})
	ok, msg, verified := collectPVEHAFencing(context.Background())
	if !ok || msg != "" || !verified {
		t.Errorf("ok=%v msg=%q verified=%v, want true/empty/true", ok, msg, verified)
	}
}

func TestCollectPVEHAFencing_Fenced(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/cluster/ha/status/current", "--output-format", "json"},
			`[{"id":"quorum","type":"quorum","status":"OK"},{"id":"fencing","type":"fencing","status":"error: no watchdog"}]`, 0)
	})
	ok, msg, verified := collectPVEHAFencing(context.Background())
	if ok || msg == "" || !verified {
		t.Errorf("ok=%v msg=%q verified=%v, want false/nonempty/true", ok, msg, verified)
	}
}

func TestCollectPVEHAFencing_EndpointNotImplementedIsAbsent(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/cluster/ha/status/current", "--output-format", "json"},
			"501 Method 'GET /cluster/ha/status/current' not implemented\n", 2)
	})
	ok, msg, verified := collectPVEHAFencing(context.Background())
	if !ok || msg != "" || !verified {
		t.Errorf("ok=%v msg=%q verified=%v, want true/empty/true (HA endpoint absent is not a failure)", ok, msg, verified)
	}
}

// DD-COLLECTOR-GAPS-1 Medium #11: any other pvesh failure (timeout, permission,
// wedged pmxcfs, pvesh missing) is not "no HA configured" — fencing is unverified.
func TestCollectPVEHAFencing_OtherFailuresAreUnverified(t *testing.T) {
	cases := map[string]func(b *source.Bundle){
		"timeout": func(b *source.Bundle) {
			b.PutCmd("pvesh", []string{"get", "/cluster/ha/status/current", "--output-format", "json"},
				"cluster not ready - no quorum? (500)\n", 2)
		},
		"spawn failure": func(b *source.Bundle) {
			b.PutCmdNotFound("pvesh", []string{"get", "/cluster/ha/status/current", "--output-format", "json"})
		},
	}
	for name, seed := range cases {
		t.Run(name, func(t *testing.T) {
			withFixtureSource(t, seed)
			ok, _, verified := collectPVEHAFencing(context.Background())
			if !ok || verified {
				t.Errorf("ok=%v verified=%v, want true/false (not 'HA absent')", ok, verified)
			}
		})
	}
}

func TestCollectPVEHAFencing_Unparseable(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/cluster/ha/status/current", "--output-format", "json"}, "garbage", 0)
	})
	ok, _, verified := collectPVEHAFencing(context.Background())
	if !ok || verified {
		t.Errorf("ok=%v verified=%v, want true/false", ok, verified)
	}
}

func TestCollectPVEStorages_Happy(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/storage", "--output-format", "json"},
			`[{"storage":"local","type":"dir","used":5368709120,"total":10737418240,"active":1,"enabled":1}]`, 0)
	})
	storages, verified := collectPVEStorages(context.Background())
	if !verified {
		t.Fatal("expected verified=true")
	}
	if len(storages) != 1 {
		t.Fatalf("expected 1 storage, got %d", len(storages))
	}
	s := storages[0]
	if s.Name != "local" || s.UsedGB != 5 || s.TotalGB != 10 || s.UsedPct != 50 || !s.Enabled {
		t.Errorf("storage = %+v", s)
	}
}

// §O.4 — a storage disabled via storage.cfg reports active:0, enabled:0; dsd
// must be able to tell that apart from an enabled storage that failed to
// activate (active:0, enabled:1).
func TestCollectPVEStorages_DisabledVsInactive(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/storage", "--output-format", "json"},
			`[{"storage":"old-nfs","type":"dir","used":0,"total":0,"active":0,"enabled":0},`+
				`{"storage":"broken-mount","type":"dir","used":0,"total":0,"active":0,"enabled":1}]`, 0)
	})
	storages, verified := collectPVEStorages(context.Background())
	if !verified {
		t.Fatal("expected verified=true")
	}
	if len(storages) != 2 {
		t.Fatalf("expected 2 storages, got %d", len(storages))
	}
	if storages[0].Active || storages[0].Enabled {
		t.Errorf("old-nfs = %+v, want active=false enabled=false", storages[0])
	}
	if storages[1].Active || !storages[1].Enabled {
		t.Errorf("broken-mount = %+v, want active=false enabled=true", storages[1])
	}
}

func TestCollectPVEStorages_Error(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("pvesh", []string{"get", "/nodes/localhost/storage", "--output-format", "json"})
	})
	storages, verified := collectPVEStorages(context.Background())
	if storages != nil || verified {
		t.Errorf("expected nil/false on error, got %v/%v", storages, verified)
	}
}

func TestCollectPVEGuests_Happy(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/qemu", "--output-format", "json"},
			`[{"vmid":100,"name":"web","status":"running","cpus":2,"maxmem":2147483648},{"vmid":101,"name":"tpl","status":"stopped","template":1}]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/lxc", "--output-format", "json"},
			`[{"vmid":200,"name":"ct1","status":"paused"}]`, 0)
	})
	guests, running, stopped, paused, verified := collectPVEGuests(context.Background())
	if len(guests) != 3 {
		t.Fatalf("expected 3 guests, got %d", len(guests))
	}
	if running != 1 || stopped != 1 || paused != 1 {
		t.Errorf("running=%d stopped=%d paused=%d, want 1/1/1", running, stopped, paused)
	}
	if !verified {
		t.Error("expected verified=true when both qemu and lxc queries succeed")
	}
}

func TestCollectPVEGuests_QemuFailsLXCSucceeds(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("pvesh", []string{"get", "/nodes/localhost/qemu", "--output-format", "json"})
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/lxc", "--output-format", "json"},
			`[{"vmid":200,"name":"ct1","status":"running"}]`, 0)
	})
	guests, running, _, _, verified := collectPVEGuests(context.Background())
	if len(guests) != 1 || running != 1 {
		t.Errorf("expected 1 running guest from lxc despite qemu failure, got %d guests running=%d", len(guests), running)
	}
	// internal-models-11-02: a partial failure (qemu errored even though lxc
	// succeeded and returned real guests) must still report verified=false —
	// the guest list is incomplete, not confirmed exhaustive.
	if verified {
		t.Error("expected verified=false when the qemu sub-query failed, even though lxc succeeded")
	}
}

func TestCollectPVEGuests_BadJSON(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/qemu", "--output-format", "json"},
			"not valid json", 0)
		b.PutCmdNotFound("pvesh", []string{"get", "/nodes/localhost/lxc", "--output-format", "json"})
	})
	guests, _, _, _, verified := collectPVEGuests(context.Background())
	if len(guests) != 0 {
		t.Errorf("expected 0 guests when JSON is invalid, got %d", len(guests))
	}
	if verified {
		t.Error("expected verified=false when JSON is invalid")
	}
}

func TestCollectPVEResourceUsage(t *testing.T) {
	t.Parallel()
	guests := []models.PVEGuest{
		{VMID: 100, Status: "running", CPUs: 2, MaxMemGB: 4},
		{VMID: 101, Status: "stopped", CPUs: 4, MaxMemGB: 8},
		{VMID: 102, Status: "running", CPUs: 1, MaxMemGB: 2},
	}
	vcpus, memGB := collectPVEResourceUsage(guests)
	if vcpus != 3 {
		t.Errorf("vcpus = %d, want 3 (stopped guest excluded)", vcpus)
	}
	if memGB != 6 {
		t.Errorf("memGB = %v, want 6", memGB)
	}
}

func TestCollectPhysicalCores_Happy(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/proc/cpuinfo", []byte(
			"physical id\t: 0\ncore id\t\t: 0\n\nphysical id\t: 0\ncore id\t\t: 1\n\nphysical id\t: 0\ncore id\t\t: 0\n"))
	})
	// Two distinct (physical,core) pairs seen: (0,0) and (0,1); (0,0) repeats (hyperthread sibling).
	if got := collectPhysicalCores(); got != 2 {
		t.Errorf("collectPhysicalCores() = %d, want 2", got)
	}
}

func TestCollectPhysicalCores_FallsBackToNumCPU(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/proc/cpuinfo", []byte("model name\t: Fake CPU\n"))
	})
	if got := collectPhysicalCores(); got <= 0 {
		t.Errorf("collectPhysicalCores() = %d, want runtime.NumCPU() fallback (>0)", got)
	}
}

func TestCollectHostMemGB(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/proc/meminfo", []byte("MemTotal:       16777216 kB\nMemFree:        1000 kB\n"))
	})
	if got := collectHostMemGB(); got != 16 {
		t.Errorf("collectHostMemGB() = %v, want 16", got)
	}
}

// TestCollectHostMemGB_NoMemTotalLine guards the final `return 0` fall-through:
// /proc/meminfo is readable but contains no MemTotal: line at all — distinct
// from the file-unreadable case below.
func TestCollectHostMemGB_NoMemTotalLine(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/proc/meminfo", []byte("MemFree:        1000 kB\n"))
	})
	if got := collectHostMemGB(); got != 0 {
		t.Errorf("collectHostMemGB() = %v, want 0 (no MemTotal line)", got)
	}
}

// TestCollectHostMemGB_MalformedMemTotalLine guards the `len(fields) >= 2`
// guard: a MemTotal: line with no numeric value must be skipped (falling to
// the final return 0) rather than index out of range.
func TestCollectHostMemGB_MalformedMemTotalLine(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/proc/meminfo", []byte("MemTotal:\nMemFree:        1000 kB\n"))
	})
	if got := collectHostMemGB(); got != 0 {
		t.Errorf("collectHostMemGB() = %v, want 0 (malformed MemTotal line)", got)
	}
}

func TestCollectHostMemGB_Unreadable(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {})
	if got := collectHostMemGB(); got != 0 {
		t.Errorf("collectHostMemGB() = %v, want 0", got)
	}
}

func TestCollectPVETaskErrors_Happy(t *testing.T) {
	now := time.Now()
	withFixtureSource(t, func(b *source.Bundle) {
		recent := now.Add(-1 * time.Hour).Unix()
		old := now.Add(-48 * time.Hour).Unix()
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/tasks", "--limit", "100", "--output-format", "json"},
			`[{"type":"vzdump","id":"100","exitstatus":"backup failed","status":"stopped","starttime":`+strconv.FormatInt(recent, 10)+`},`+
				`{"type":"qmigrate","id":"101","exitstatus":"OK","status":"stopped","starttime":`+strconv.FormatInt(recent, 10)+`},`+
				`{"type":"vzdump","id":"102","exitstatus":"failed","status":"stopped","starttime":`+strconv.FormatInt(old, 10)+`}]`, 0)
	})
	errs, verified := collectPVETaskErrors(context.Background())
	if !verified {
		t.Fatal("expected verified=true")
	}
	if len(errs) != 1 {
		t.Fatalf("expected 1 recent task error (old one excluded by 24h cutoff), got %d: %+v", len(errs), errs)
	}
	if errs[0].VMID != "100" || errs[0].Msg != "backup failed" {
		t.Errorf("err = %+v", errs[0])
	}
}

func TestCollectPVETaskErrors_QueryFails(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("pvesh", []string{"get", "/nodes/localhost/tasks", "--limit", "100", "--output-format", "json"})
	})
	errs, verified := collectPVETaskErrors(context.Background())
	if errs != nil || verified {
		t.Errorf("expected nil/false on query failure, got %v/%v", errs, verified)
	}
}

func TestCollectPVETaskErrors_BadJSON(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/tasks", "--limit", "100", "--output-format", "json"},
			"not valid json", 0)
	})
	errs, verified := collectPVETaskErrors(context.Background())
	if errs != nil || verified {
		t.Errorf("expected nil/false on bad JSON, got %v/%v", errs, verified)
	}
}

func TestCollectPVEBridges_Happy(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/network", "--output-format", "json"},
			`[{"iface":"vmbr0","type":"bridge","active":1,"bridge_ports":"eno1"},{"iface":"eno1","type":"eth","active":1}]`, 0)
		b.PutFile("/sys/class/net/vmbr0/bridge/stp_state", []byte("1\n"))
	})
	bridges, verified := collectPVEBridges(context.Background())
	if len(bridges) != 1 {
		t.Fatalf("expected 1 bridge (eth iface excluded), got %d", len(bridges))
	}
	br := bridges[0]
	if br.Name != "vmbr0" || !br.Active || !br.HasUplink || !br.STPEnabled {
		t.Errorf("bridge = %+v", br)
	}
	if !verified {
		t.Error("expected verified=true on a successful query")
	}
}

// TestCollectPVEBridges_QueryFails guards internal-models-11-03: a failed
// network query must report verified=false, distinguishing it from a
// genuinely bridge-less node (which cannot happen on a real PVE node, but the
// zero-value result must not be silently trusted as if it could).
func TestCollectPVEBridges_QueryFails(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("pvesh", []string{"get", "/nodes/localhost/network", "--output-format", "json"})
	})
	bridges, verified := collectPVEBridges(context.Background())
	if bridges != nil {
		t.Errorf("expected nil, got %v", bridges)
	}
	if verified {
		t.Error("expected verified=false on a query failure")
	}
}

func TestCollectPVEBridges_BadJSON(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/network", "--output-format", "json"},
			"not valid json", 0)
	})
	bridges, verified := collectPVEBridges(context.Background())
	if bridges != nil {
		t.Errorf("expected nil on bad JSON, got %v", bridges)
	}
	if verified {
		t.Error("expected verified=false on bad JSON")
	}
}

func TestCollectPhysicalCores_Unreadable(t *testing.T) {
	withFixtureSource(t, func(_ *source.Bundle) {}) // /proc/cpuinfo not seeded
	if got := collectPhysicalCores(); got != 0 {
		t.Errorf("collectPhysicalCores() = %d, want 0 when /proc/cpuinfo is unreadable", got)
	}
}

func TestBridgeSTPEnabled(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutFile("/sys/class/net/vmbr0/bridge/stp_state", []byte("1\n"))
	})
	if !bridgeSTPEnabled("vmbr0") {
		t.Error("expected STP enabled")
	}
}

func TestBridgeSTPEnabled_Unreadable(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {})
	if bridgeSTPEnabled("vmbr0") {
		t.Error("expected STP disabled when sysfs file unreadable")
	}
}

func TestNewestBackupTime(t *testing.T) {
	t.Parallel()
	now := time.Now()
	byVM := map[int]time.Time{
		100: now.Add(-2 * 24 * time.Hour),
		101: now.Add(-5 * 24 * time.Hour),
	}
	got := newestBackupTime(byVM)
	if !got.Equal(byVM[100]) {
		t.Errorf("newestBackupTime() = %v, want %v (VMID 100, most recent)", got, byVM[100])
	}
}

func TestNewestBackupTime_Empty(t *testing.T) {
	t.Parallel()
	if got := newestBackupTime(nil); !got.IsZero() {
		t.Errorf("expected zero time, got %v", got)
	}
}

func TestScanBackupDumpDir(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		path := "/mnt/data/dump/vzdump-qemu-100-2024_06_03-19_16_09.vma.zst"
		b.PutGlob("/mnt/data/dump/vzdump-*.vma.zst", []string{path})
		b.PutStat(path, source.FileMeta{ModTime: time.Now().Add(-3 * 24 * time.Hour)})
	})
	got := scanBackupDumpDir()
	if len(got) != 1 {
		t.Fatalf("expected 1 VMID, got %d: %v", len(got), got)
	}
	if _, ok := got[100]; !ok {
		t.Error("expected VMID 100 present")
	}
}

func TestCollectPVEBackupAgeFromLogs_Success(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob("/var/log/vzdump/*.log", []string{"/var/log/vzdump/qemu-100.log"})
		b.PutStat("/var/log/vzdump/qemu-100.log", source.FileMeta{ModTime: time.Now().Add(-4 * 24 * time.Hour)})
		b.PutFile("/var/log/vzdump/qemu-100.log", []byte("INFO: starting backup\nINFO: Backup job finished successfully\n"))
	})
	got := collectPVEBackupAgeFromLogs()
	if got != 4 {
		t.Errorf("collectPVEBackupAgeFromLogs() = %d, want 4", got)
	}
}

func TestCollectPVEBackupAgeFromLogs_NoSuccessLine(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob("/var/log/vzdump/*.log", []string{"/var/log/vzdump/qemu-100.log"})
		b.PutStat("/var/log/vzdump/qemu-100.log", source.FileMeta{ModTime: time.Now()})
		b.PutFile("/var/log/vzdump/qemu-100.log", []byte("ERROR: backup job failed\n"))
	})
	if got := collectPVEBackupAgeFromLogs(); got != -1 {
		t.Errorf("collectPVEBackupAgeFromLogs() = %d, want -1 (no success line)", got)
	}
}

func TestCollectPVEBackupAgeFromLogs_NoLogs(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {})
	if got := collectPVEBackupAgeFromLogs(); got != -1 {
		t.Errorf("collectPVEBackupAgeFromLogs() = %d, want -1", got)
	}
}

// TestCollectPVEBackupAgeFromLogs_StatFails guards the per-file statFile
// error continue: a glob match that can't be stat'd must be skipped, not
// abort the whole scan.
func TestCollectPVEBackupAgeFromLogs_StatFails(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob("/var/log/vzdump/*.log", []string{"/var/log/vzdump/qemu-100.log"})
		// No PutStat seeded -> statFile errors.
	})
	if got := collectPVEBackupAgeFromLogs(); got != -1 {
		t.Errorf("collectPVEBackupAgeFromLogs() = %d, want -1 (stat failure skipped)", got)
	}
}

// TestCollectPVEBackupAgeFromLogs_OpenFails guards the per-file openFile
// error continue: a stat-able but unreadable log file must be skipped.
func TestCollectPVEBackupAgeFromLogs_OpenFails(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob("/var/log/vzdump/*.log", []string{"/var/log/vzdump/qemu-100.log"})
		b.PutStat("/var/log/vzdump/qemu-100.log", source.FileMeta{ModTime: time.Now()})
		// No PutFile seeded -> openFile (via ReadFile) errors.
	})
	if got := collectPVEBackupAgeFromLogs(); got != -1 {
		t.Errorf("collectPVEBackupAgeFromLogs() = %d, want -1 (open failure skipped)", got)
	}
}

// TestCollectPVEBackupAgeFromLogs_NewestSuccessWins guards the ModTime
// comparison across multiple successful logs: the OLDER successful log must
// not overwrite the newer one just because it's scanned later/first —
// exercises fi.ModTime.After(newest) actually being false on the older entry.
func TestCollectPVEBackupAgeFromLogs_NewestSuccessWins(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutGlob("/var/log/vzdump/*.log", []string{
			"/var/log/vzdump/qemu-100.log",
			"/var/log/vzdump/qemu-101.log",
		})
		b.PutStat("/var/log/vzdump/qemu-100.log", source.FileMeta{ModTime: time.Now().Add(-10 * 24 * time.Hour)})
		b.PutFile("/var/log/vzdump/qemu-100.log", []byte("INFO: Backup job finished successfully\n"))
		b.PutStat("/var/log/vzdump/qemu-101.log", source.FileMeta{ModTime: time.Now().Add(-1 * 24 * time.Hour)})
		b.PutFile("/var/log/vzdump/qemu-101.log", []byte("INFO: Backup job finished successfully\n"))
	})
	got := collectPVEBackupAgeFromLogs()
	if got != 1 {
		t.Errorf("collectPVEBackupAgeFromLogs() = %d, want 1 (the newer of the two successful logs)", got)
	}
}

func TestCollectPVEBackups_ViaTasks(t *testing.T) {
	now := time.Now()
	withFixtureSource(t, func(b *source.Bundle) {
		end := now.Add(-2 * 24 * time.Hour).Unix()
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/tasks", "--output-format", "json", "--typefilter", "vzdump", "--limit", "200"},
			`[{"id":"100","status":"OK","endtime":`+strconv.FormatInt(end, 10)+`}]`, 0)
	})
	guests := []models.PVEGuest{{VMID: 100, Name: "web"}}
	tasks, ageDays, statuses, verified := collectPVEBackups(context.Background(), guests)
	if !verified {
		t.Fatal("expected verified=true")
	}
	if ageDays != 2 {
		t.Errorf("ageDays = %d, want 2", ageDays)
	}
	if len(tasks) == 0 {
		t.Error("expected recent task recorded (within 7-day window)")
	}
	if len(statuses) != 1 || statuses[0].LastBackupDays != 2 {
		t.Errorf("statuses = %+v", statuses)
	}
}

func TestCollectPVEBackups_PveshFailsFallsBackToDisk(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("pvesh", []string{"get", "/nodes/localhost/tasks", "--output-format", "json", "--typefilter", "vzdump", "--limit", "200"})
		path := "/mnt/data/dump/vzdump-qemu-100-2024_06_03-19_16_09.vma.zst"
		b.PutGlob("/mnt/data/dump/vzdump-*.vma.zst", []string{path})
		b.PutStat(path, source.FileMeta{ModTime: time.Now().Add(-6 * 24 * time.Hour)})
	})
	guests := []models.PVEGuest{{VMID: 100, Name: "web"}}
	_, ageDays, statuses, verified := collectPVEBackups(context.Background(), guests)
	if !verified {
		t.Error("expected verified=true from disk fallback")
	}
	if ageDays != 6 {
		t.Errorf("ageDays = %d, want 6", ageDays)
	}
	if len(statuses) != 1 || statuses[0].LastBackupDays != 6 {
		t.Errorf("statuses = %+v", statuses)
	}
}

func TestCollectPVEBackups_PveshFailsNoDiskData(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("pvesh", []string{"get", "/nodes/localhost/tasks", "--output-format", "json", "--typefilter", "vzdump", "--limit", "200"})
	})
	guests := []models.PVEGuest{{VMID: 100, Name: "web"}}
	_, ageDays, statuses, verified := collectPVEBackups(context.Background(), guests)
	if verified {
		t.Error("expected verified=false when neither pvesh nor disk scan found anything")
	}
	if ageDays != -1 {
		t.Errorf("ageDays = %d, want -1", ageDays)
	}
	if len(statuses) != 1 || statuses[0].LastBackupDays != -1 {
		t.Errorf("statuses = %+v", statuses)
	}
}

// TestCollectPVEStorages_BadJSON covers pve_linux.go:305.60,307.3 — the
// json.Unmarshal error path when pvesh exits 0 but returns malformed JSON.
func TestCollectPVEStorages_BadJSON(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/storage", "--output-format", "json"},
			`not valid json`, 0)
	})
	storages, verified := collectPVEStorages(context.Background())
	if storages != nil || verified {
		t.Errorf("expected nil/false on bad JSON, got %v/%v", storages, verified)
	}
}

// TestCollectPVEBackups_TasksSucceedAgeFromDisk covers pve_linux.go:375.58,377.4 —
// the ageDays derivation from the dump-dir when pvesh task query succeeds but
// returns no successful tasks (empty list). With disk backup data present,
// ageDays must be derived from the newest archive mtime rather than staying -1.
func TestCollectPVEBackups_TasksSucceedAgeFromDisk(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/tasks", "--output-format", "json",
			"--typefilter", "vzdump", "--limit", "200"}, `[]`, 0)
		path := "/mnt/data/dump/vzdump-qemu-100-2024_06_03-19_16_09.vma.zst"
		b.PutGlob("/mnt/data/dump/vzdump-*.vma.zst", []string{path})
		b.PutStat(path, source.FileMeta{ModTime: time.Now().Add(-3 * 24 * time.Hour)})
	})
	guests := []models.PVEGuest{{VMID: 100, Name: "web"}}
	_, ageDays, _, verified := collectPVEBackups(context.Background(), guests)
	if !verified {
		t.Error("expected verified=true (pvesh task query succeeded)")
	}
	if ageDays != 3 {
		t.Errorf("ageDays = %d, want 3 (derived from disk archive mtime)", ageDays)
	}
}

func TestCollectPVEPerf_Available(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutStat("/usr/bin/pveperf", source.FileMeta{})
		b.PutCmd("pveperf", []string{"/"},
			"CPU BOGOMIPS:      44800.00\nREGEX/SECOND:      1234567\nBUFFERED READS:    469.31 MB/sec\nAVERAGE SEEK TIME: 0.15 ms\nFSYNCS/SECOND:     2500.00\nDNS EXT:           25.30 ms\nDNS INT:           1.20 ms\n", 0)
	})
	perf := CollectPVEPerf(context.Background(), "/")
	if !perf.Available {
		t.Fatal("expected Available=true")
	}
	if perf.CPUBogomips != 44800.00 {
		t.Errorf("CPUBogomips = %v, want 44800", perf.CPUBogomips)
	}
	if perf.BufferedReadMB != 469.31 {
		t.Errorf("BufferedReadMB = %v, want 469.31", perf.BufferedReadMB)
	}
	if perf.FsyncsPerSec != 2500.00 {
		t.Errorf("FsyncsPerSec = %v, want 2500", perf.FsyncsPerSec)
	}
}

func TestCollectPVEPerf_NotAvailable(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {})
	perf := collectPVEPerf(context.Background(), "/")
	if perf.Available {
		t.Error("expected Available=false when pveperf binary absent")
	}
}

// TestCollectPVEPerf_CommandFailsNoOutput guards the `err != nil &&
// TrimSpace(out)==""` short-circuit: pveperf is present but the run genuinely
// fails with no partial stdout — must return the bare Available=true perf
// with no metrics, not attempt to parse an empty string.
func TestCollectPVEPerf_CommandFailsNoOutput(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutStat("/usr/bin/pveperf", source.FileMeta{})
		b.PutCmd("pveperf", []string{"/"}, "", 1)
	})
	perf := collectPVEPerf(context.Background(), "/")
	if !perf.Available {
		t.Error("expected Available=true (binary present)")
	}
	if perf.CPUBogomips != 0 {
		t.Errorf("CPUBogomips = %v, want 0 (no metrics parsed)", perf.CPUBogomips)
	}
}

// TestCollectPVEPerf_MalformedLinesSkipped guards the three per-line parse
// guards that a clean fixture never exercises: no colon at all (len(parts)
// != 2), a colon with an empty/whitespace-only value (numStr empty), and a
// non-numeric value (parseFiniteFloat fails) — each must be skipped without
// aborting the rest of the parse.
func TestCollectPVEPerf_MalformedLinesSkipped(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutStat("/usr/bin/pveperf", source.FileMeta{})
		b.PutCmd("pveperf", []string{"/"},
			"this line has no colon\n"+
				"EMPTY VALUE:    \n"+
				"CPU BOGOMIPS:      not-a-number\n"+
				"FSYNCS/SECOND:     2500.00\n",
			0)
	})
	perf := collectPVEPerf(context.Background(), "/")
	if perf.CPUBogomips != 0 {
		t.Errorf("CPUBogomips = %v, want 0 (non-numeric value skipped)", perf.CPUBogomips)
	}
	if perf.FsyncsPerSec != 2500.00 {
		t.Errorf("FsyncsPerSec = %v, want 2500 (the one well-formed line after the malformed ones)", perf.FsyncsPerSec)
	}
}

func TestCollectPVESnapshots(t *testing.T) {
	old := time.Now().AddDate(0, 0, -100).Unix()
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/qemu/100/snapshot", "--output-format", "json"},
			fmt.Sprintf(`[{"name":"pre-upgrade","snaptime":%d},{"name":"recent","snaptime":%d},{"name":"current"}]`, old, time.Now().Unix()), 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/lxc/200/snapshot", "--output-format", "json"},
			`[{"name":"current"}]`, 0)
	})
	guests := []models.PVEGuest{{VMID: 100, Type: "qemu"}, {VMID: 200, Type: "lxc"}}
	if !collectPVESnapshots(context.Background(), guests) {
		t.Fatal("expected verified")
	}
	if guests[0].SnapshotCount != 2 || guests[0].OldestSnapshotDays < 99 || guests[0].OldestSnapshotDays > 101 {
		t.Errorf("vm100 = %+v, want 2 snapshots, oldest ~100d (current excluded)", guests[0])
	}
	if guests[1].SnapshotCount != 0 {
		t.Errorf("ct200 = %+v, want 0", guests[1])
	}
}

func TestCollectPVESnapshots_FailureIsUnverified(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/qemu/100/snapshot", "--output-format", "json"}, "garbage", 0)
	})
	if collectPVESnapshots(context.Background(), []models.PVEGuest{{VMID: 100, Type: "qemu"}}) {
		t.Error("unparseable snapshot list must be unverified")
	}
}

func TestCollectPVEHA_FreezeAndStateError(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/cluster/ha/status/current", "--output-format", "json"},
			`[{"id":"quorum","type":"quorum","status":"OK"},`+
				`{"id":"service:vm:100","type":"service","state":"freeze","status":"vm:100"},`+
				`{"id":"service:vm:101","type":"service","state":"error","status":"vm:101"},`+
				`{"id":"service:vm:102","type":"service","state":"started","status":"vm:102"}]`, 0)
	})
	ok, _, verified, issues := collectPVEHA(context.Background())
	if !ok || !verified {
		t.Fatalf("ok=%v verified=%v, want true/true (no fencing-status hit)", ok, verified)
	}
	if len(issues) != 2 || issues[0].Level != "WARN" || issues[1].Level != "CRIT" {
		t.Errorf("issues = %+v, want freeze WARN then error CRIT", issues)
	}
}

func TestCollectPVEHA_Branches(t *testing.T) {
	path := []string{"get", "/cluster/ha/status/current", "--output-format", "json"}
	cases := []struct {
		name       string
		seed       func(b *source.Bundle)
		wantOK     bool
		wantVerif  bool
		wantMsg    string
		wantIssues int
	}{
		{"pvesh error not implemented", func(b *source.Bundle) { b.PutCmd("pvesh", path, "501 not implemented", 1) }, true, true, "", 0},
		{"pvesh error other", func(b *source.Bundle) { b.PutCmd("pvesh", path, "permission denied", 1) }, true, false, "", 0},
		{"unparseable", func(b *source.Bundle) { b.PutCmd("pvesh", path, "garbage", 0) }, true, false, "", 0},
		{"fencing hit keeps first message", func(b *source.Bundle) {
			b.PutCmd("pvesh", path, `[{"id":"a","type":"fencing","status":"error: no watchdog"},{"id":"b","type":"fencing","status":"error"}]`, 0)
		}, false, true, `HA fencing "a" is in "error: no watchdog" state`, 0},
		{"real errored service is a CRIT issue, not a fencing fault", func(b *source.Bundle) {
			b.PutCmd("pvesh", path, `[{"id":"fencing","type":"fencing","status":"armed (CRM watchdog active)"},{"id":"service:vm:300","type":"service","state":"error","status":"vm:300 (pve3, error)"}]`, 0)
		}, true, true, "", 1},
		{"dead lrm is a CRIT issue", func(b *source.Bundle) {
			b.PutCmd("pvesh", path, `[{"id":"lrm:pve2","type":"lrm","status":"pve2 (old timestamp - dead?, watchdog standby)"}]`, 0)
		}, true, true, "", 1},
		{"state error is CRIT issue", func(b *source.Bundle) {
			b.PutCmd("pvesh", path, `[{"id":"c","type":"service","state":"fence","status":"x"}]`, 0)
		}, true, true, "", 1},
	}
	for _, c := range cases {
		withFixtureSource(t, c.seed)
		ok, msg, verified, issues := collectPVEHA(context.Background())
		if ok != c.wantOK || verified != c.wantVerif || msg != c.wantMsg || len(issues) != c.wantIssues {
			t.Errorf("%s: ok=%v verified=%v msg=%q issues=%d", c.name, ok, verified, msg, len(issues))
		}
	}
	// The wrapper keeps the original three-value contract.
	withFixtureSource(t, func(b *source.Bundle) { b.PutCmd("pvesh", path, `[]`, 0) })
	if ok, _, verified := collectPVEHAFencing(context.Background()); !ok || !verified {
		t.Errorf("collectPVEHAFencing ok=%v verified=%v, want true/true", ok, verified)
	}
}

func TestCollectPVESnapshots_ReadErrorAndCap(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {}) // no pvesh seeded: every call errors
	if collectPVESnapshots(context.Background(), []models.PVEGuest{{VMID: 1, Type: "qemu"}}) {
		t.Error("unreadable snapshot list must be unverified")
	}
	guests := make([]models.PVEGuest, maxSnapshotGuests+1)
	for i := range guests {
		guests[i] = models.PVEGuest{VMID: i + 1, Type: "qemu"}
	}
	if collectPVESnapshots(context.Background(), guests) {
		t.Error("truncated guest list must be unverified")
	}
}

func TestParseQuorumVotes(t *testing.T) {
	out := "Votequorum information\n----------------------\nExpected votes:   1\nHighest expected: 1\nTotal votes:      1\nQuorum:           1  \nFlags:            Quorate\n"
	e, tot := parseQuorumVotes(out)
	if e != 1 || tot != 1 {
		t.Errorf("votes = %d/%d, want 1/1", e, tot)
	}
	if e, tot := parseQuorumVotes("garbage"); e != 0 || tot != 0 {
		t.Errorf("garbage = %d/%d, want zeros", e, tot)
	}
}

func TestParseConfiguredVotes(t *testing.T) {
	conf := "node {\n name: a\n quorum_votes: 1\n}\nnode {\n name: b\n quorum_votes: 2\n}\n"
	if n := parseConfiguredVotes(conf); n != 3 {
		t.Errorf("configured votes = %d, want 3", n)
	}
	if n := parseConfiguredVotes(""); n != 0 {
		t.Errorf("empty = %d, want 0", n)
	}
}

func TestParseCorosyncLinks(t *testing.T) {
	one := "nodelist {\n node {\n  name: a\n  ring0_addr: 10.0.0.1\n }\n node {\n  name: b\n  ring0_addr: 10.0.0.2\n }\n}\n"
	if n := parseCorosyncLinks(one); n != 1 {
		t.Errorf("single link = %d, want 1", n)
	}
	two := one + " ring1_addr: 10.1.0.1\n ring1_addr: 10.1.0.2\n"
	if n := parseCorosyncLinks(two); n != 2 {
		t.Errorf("two links = %d, want 2", n)
	}
	if n := parseCorosyncLinks(""); n != 0 {
		t.Errorf("empty = %d, want 0", n)
	}
}

func TestParseCorosyncJournal(t *testing.T) {
	out := "[KNET  ] link: host: 3 link: 0 is down\n[KNET  ] link: host: 2 link: 0 is down\n[KNET  ] rx: host: 3 link: 0 is up\n" +
		"[TOTEM ] Token has not been received in 2343 ms\n[TOTEM ] A processor failed, forming new configuration: token timed out\n" +
		"[TOTEM ] Retransmit List: 28 1d\n[TOTEM ] Retransmit List: 15 16\n[TOTEM ] Retransmit List: 17\n"
	d, tl, r := parseCorosyncJournal(out)
	if d != 2 || tl != 2 || r != 3 {
		t.Errorf("journal = downs %d tokens %d retrans %d, want 2/2/3", d, tl, r)
	}
}

func TestPVEStoppedServices(t *testing.T) {
	up := func(string) bool { return true }
	if got := pveStoppedServices(up, true); len(got) != 0 {
		t.Errorf("all up = %v, want none", got)
	}
	down := func(u string) bool { return u != "pveproxy" && u != "corosync" }
	if got := pveStoppedServices(down, true); len(got) != 2 || got[0] != "pveproxy" || got[1] != "corosync" {
		t.Errorf("clustered = %v, want pveproxy and corosync", got)
	}
	if got := pveStoppedServices(down, false); len(got) != 1 || got[0] != "pveproxy" {
		t.Errorf("standalone must not check corosync, got %v", got)
	}
}

func TestCollectPVEGuests_Lock(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/qemu", "--output-format", "json"},
			`[{"vmid":300,"name":"snaptest","status":"stopped","lock":"backup"},{"vmid":301,"name":"free","status":"running"}]`, 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/localhost/lxc", "--output-format", "json"}, `[]`, 0)
	})
	guests, _, _, _, ok := collectPVEGuests(context.Background())
	if !ok || len(guests) != 2 || guests[0].Lock != "backup" || guests[1].Lock != "" {
		t.Errorf("guests = %+v ok=%v, want 300 locked 'backup' and 301 unlocked", guests, ok)
	}
}

func TestPVEClockSkew(t *testing.T) {
	if got := pveClockSkew(1000, 998, 1000); got != 1 {
		t.Errorf("skew = %d, want 1 (remote minus midpoint 999)", got)
	}
	if got := pveClockSkew(500, 998, 1000); got != -499 {
		t.Errorf("behind = %d, want -499", got)
	}
}

func TestCollectPVEClockSkew(t *testing.T) {
	now := time.Now().Unix()
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("pvesh", []string{"get", "/nodes/b/time", "--output-format", "json"}, fmt.Sprintf(`{"time":%d}`, now+420), 0)
		b.PutCmd("pvesh", []string{"get", "/nodes/c/time", "--output-format", "json"}, "boom", 1)
	})
	nodes := []models.PVENode{{Name: "a", Online: true}, {Name: "b", Online: true}, {Name: "c", Online: true}, {Name: "d", Online: false}}
	// a has no fixture: the query fails and the node stays unmeasured.
	collectPVEClockSkew(context.Background(), nodes)
	if d := nodes[1].ClockSkewSec; d < 418 || d > 422 {
		t.Errorf("node b skew = %d, want about +420", d)
	}
	if nodes[0].ClockSkewSec != 0 || nodes[2].ClockSkewSec != 0 || nodes[3].ClockSkewSec != 0 {
		t.Errorf("failed/offline nodes must stay 0: %+v", nodes)
	}
}

func TestPVEConfigIssues(t *testing.T) {
	const conf = "nodelist {\n  node {\n    name: a\n    quorum_votes: 1\n    ring0_addr: 10.0.0.1\n  }\n  node {\n    name: b\n    quorum_votes: 1\n    ring0_addr: pve-b\n  }\n}\ntotem {\n  config_version: 4\n}\n"
	got := pveConfigIssues(pveConfigInputs{Clustered: true, Hostname: "a", HostsFile: "127.0.0.1 localhost\n127.0.1.1 a.lan a\n",
		PVEConf: conf, LocalConf: strings.Replace(conf, "config_version: 4", "config_version: 3", 1),
		PVEConfErr: ""})
	want := []string{"resolves to 127.0.1.1", "two-node cluster without a QDevice", "hostname (pve-b)", "version 4", "version 3"}
	var all string
	for _, g := range got {
		all += g.Msg + "\n"
	}
	for _, w := range want {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in:\n%s", w, all)
		}
	}
	// healthy: real address for the hostname, qdevice present, same versions, IP rings
	ok := strings.Replace(conf, "pve-b", "10.0.0.2", 1) + "quorum {\n  device {\n    model: net\n  }\n}\n"
	if g := pveConfigIssues(pveConfigInputs{Clustered: true, Hostname: "a", HostsFile: "127.0.0.1 localhost\n10.0.0.1 a.lan a\n", PVEConf: ok, LocalConf: ok}); len(g) != 0 {
		t.Errorf("healthy config flagged: %+v", g)
	}
	// stale pmxcfs mount
	g := pveConfigIssues(pveConfigInputs{PVEConfErr: "read /etc/pve/.version: transport endpoint is not connected"})
	if len(g) != 1 || g[0].Level != "CRIT" {
		t.Errorf("stale /etc/pve not flagged CRIT: %+v", g)
	}
	// unreadable inputs stay silent (not a verdict)
	if g := pveConfigIssues(pveConfigInputs{}); len(g) != 0 {
		t.Errorf("empty inputs flagged: %+v", g)
	}
}
