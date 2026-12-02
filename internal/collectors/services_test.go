//go:build linux

package collectors

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/dashdiag/internal/config"
	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func TestServicesCollectorIdentity(t *testing.T) {
	t.Parallel()
	c := NewServicesCollector()
	if c.Name() != "Services" {
		t.Errorf("Name() = %q, want Services", c.Name())
	}
	if c.Timeout() != 10*time.Second {
		t.Errorf("Timeout() = %v, want 10s", c.Timeout())
	}
}

// TestServicesCollector_Collect_NoServicesConfigured guards the default path:
// with no ~/.dsd.yaml (or one without a services key), Collect must return an
// OK status with no probe attempted.
func TestServicesCollector_Collect_NoServicesConfigured(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // no .dsd.yaml present -> config.Load falls to defaults
	c := NewServicesCollector()
	raw, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect() error: %v", err)
	}
	info := raw.(*models.ServicesInfo)
	if info.Status != "OK" || len(info.Results) != 0 {
		t.Errorf("info = %+v, want Status=OK with no results", info)
	}
}

// TestServicesCollector_Collect_MalformedConfigDisclosed guards
// internal-config-01-01: a ~/.dsd.yaml that exists but fails to parse must
// not read identically to "no custom services configured" — Collect must
// return the config error so it surfaces as a disclosed INFO, rather than a
// silent OK/no-results that masks whatever services the user believed they'd
// configured.
func TestServicesCollector_Collect_MalformedConfigDisclosed(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfgPath := filepath.Join(home, ".dsd.yaml")
	if err := os.WriteFile(cfgPath, []byte("services: [not: valid: yaml: {{\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewServicesCollector()
	_, err := c.Collect(context.Background())
	if err == nil {
		t.Fatal("expected Collect() to return an error for a malformed ~/.dsd.yaml")
	}
}

// TestServicesCollector_Collect_WithServices exercises the full pipeline: a
// configured service is checked via checkService/cachedJSON, replaying a
// pre-seeded WARN result so the aggregate ServicesInfo.Status becomes WARN.
func TestServicesCollector_Collect_WithServices(t *testing.T) {
	// Network is off by default — opt in so this test exercises the live-probe
	// path (the fixture mocks the response, not the gate in front of it).
	t.Setenv("DSD_ALLOW_NETWORK", "1")
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfgPath := filepath.Join(home, ".dsd.yaml")
	if err := os.WriteFile(cfgPath, []byte(
		"services:\n  - name: redis\n    host: 127.0.0.1\n    port: 6379\n    protocol: tcp\n"),
		0o600); err != nil {
		t.Fatal(err)
	}

	seeded := models.ServiceResult{
		Name: "redis", Host: "127.0.0.1", Port: 6379, Protocol: "tcp",
		Reachable: false, Status: "WARN", Error: "connection refused",
	}
	seededJSON, err := json.Marshal(seeded)
	if err != nil {
		t.Fatal(err)
	}

	withCombinedFixture(t,
		map[string][]byte{"service/tcp/redis/127.0.0.1:6379": seededJSON},
		nil,
		func(_ *source.Bundle) {},
	)

	c := NewServicesCollector()
	raw, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect() error: %v", err)
	}
	info := raw.(*models.ServicesInfo)
	if len(info.Results) != 1 {
		t.Fatalf("Results = %+v, want 1 entry", info.Results)
	}
	if info.Results[0].Status != "WARN" || info.Results[0].Reachable {
		t.Errorf("Results[0] = %+v, want Status=WARN Reachable=false", info.Results[0])
	}
	if info.Status != "WARN" {
		t.Errorf("info.Status = %q, want WARN (an unreachable result without any CRIT)", info.Status)
	}
}

// TestServicesCollector_Collect_CritStatus guards the CRIT-wins aggregation:
// when any result is CRIT, the overall status must be CRIT even if scanned
// after a WARN result.
func TestServicesCollector_Collect_CritStatus(t *testing.T) {
	// Network is off by default — opt in so this test exercises the live-probe
	// path (the fixtures mock the responses, not the gate in front of them).
	t.Setenv("DSD_ALLOW_NETWORK", "1")
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfgPath := filepath.Join(home, ".dsd.yaml")
	if err := os.WriteFile(cfgPath, []byte(
		"services:\n"+
			"  - name: warnsvc\n    host: 127.0.0.1\n    port: 1111\n    protocol: tcp\n"+
			"  - name: critsvc\n    host: 127.0.0.1\n    port: 2222\n    protocol: http\n"),
		0o600); err != nil {
		t.Fatal(err)
	}

	warnResult := models.ServiceResult{Name: "warnsvc", Host: "127.0.0.1", Port: 1111, Protocol: "tcp", Status: "WARN"}
	warnJSON, err := json.Marshal(warnResult)
	if err != nil {
		t.Fatal(err)
	}
	critResult := models.ServiceResult{Name: "critsvc", Host: "127.0.0.1", Port: 2222, Protocol: "http", Status: "CRIT", StatusCode: 503}
	critJSON, err := json.Marshal(critResult)
	if err != nil {
		t.Fatal(err)
	}

	withCombinedFixture(t,
		map[string][]byte{
			"service/tcp/warnsvc/127.0.0.1:1111":  warnJSON,
			"service/http/critsvc/127.0.0.1:2222": critJSON,
		},
		nil,
		func(_ *source.Bundle) {},
	)

	c := NewServicesCollector()
	raw, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect() error: %v", err)
	}
	info := raw.(*models.ServicesInfo)
	if info.Status != "CRIT" {
		t.Errorf("info.Status = %q, want CRIT (a CRIT result must win over WARN)", info.Status)
	}
}

// TestCheckService_NetworkDisallowedByDefault_SkipsDial is a regression guard
// for the services-network-gate fix: checkService used to unconditionally dial
// an operator-configured (but never operator-typed-at-invocation) host:port,
// with no opt-out. With no --network/DSD_ALLOW_NETWORK set — the true default
// state — it must return before ever calling cachedJSON, the sole entry point
// to the live probe, proven by recording every Cached() key requested rather
// than just checking the result (which would look the same, WARN/unreachable,
// as a genuinely-attempted-but-failed probe — the same trap
// TestServicesCollector_Collect_WithServices fell into before this fix: it
// asserted only Status/Reachable, which a gate-produced WARN satisfies just as
// well as the seeded fixture it was meant to prove got read).
func TestCheckService_NetworkDisallowedByDefault_SkipsDial(t *testing.T) {
	var calls []string
	prev := SetSource(recordingCacheSource{Replay: source.NewReplay(source.NewBundle()), calls: &calls})
	t.Cleanup(func() { SetSource(prev) })

	svc := config.ServiceConfig{Name: "db", Host: "10.0.0.5", Port: 5432, Protocol: "tcp"}
	res := checkService(context.Background(), svc)

	if res.Status != "WARN" {
		t.Errorf("Status = %q, want WARN", res.Status)
	}
	if res.Reachable {
		t.Error("Reachable = true, want false — network is off by default, nothing was actually dialed")
	}
	if !strings.Contains(res.Error, "--network") || !strings.Contains(res.Error, "DSD_ALLOW_NETWORK") {
		t.Errorf("Error = %q, must name both the flag and the env var so the user knows how to fix it", res.Error)
	}
	for _, k := range calls {
		if strings.HasPrefix(k, "service/") {
			t.Errorf("Cached(%q) was requested despite network being disallowed by default", k)
		}
	}
}

// TestServicesDeep_PortProbesGated_SystemdHealthUnaffected proves the split
// this fix creates: `dsd services deep` runs ServicesCollector (port probes,
// now gated) and ServicesDeepCollector (systemd health: failed units,
// journal, masked units — always local systemctl/journalctl exec, never
// network) as two independent collectors. A user running `dsd services deep`
// with no --network must still get real systemd data — verified here by
// actually running both collectors and checking ServicesDeepCollector's
// output, not by reading the code and assuming the split holds.
func TestServicesDeep_PortProbesGated_SystemdHealthUnaffected(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfgPath := filepath.Join(home, ".dsd.yaml")
	if err := os.WriteFile(cfgPath, []byte(
		"services:\n  - name: db\n    host: 10.0.0.5\n    port: 5432\n    protocol: tcp\n"),
		0o600); err != nil {
		t.Fatal(err)
	}

	withCombinedFixture(t, nil, nil, func(b *source.Bundle) {
		b.PutCmd("systemctl", []string{"list-units", "--failed", "--plain", "--no-legend", "--no-pager"},
			"postgresql.service loaded failed failed PostgreSQL Database\n", 0)
		b.PutCmd("journalctl", []string{"-u", "postgresql.service", "-n", "8", "--no-pager", "--output=short", "--no-hostname"},
			"May 19 10:00:00 host postgresql[123]: FATAL: could not bind IPv4 socket\n", 0)
		b.PutCmd("systemctl", []string{"show", "--property=ExecMainStatus,ActiveState,SubState", "postgresql.service"},
			"ExecMainStatus=1\nActiveState=failed\nSubState=failed\n", 0)
		b.PutCmd("systemctl", []string{"show", "-p", "TriggeredBy", "--value", "postgresql.service"}, "", 0)
		b.PutCmd("systemctl", []string{"list-units", "--type=service", "--state=loaded", "--plain", "--no-legend", "--no-pager"}, "", 0)
		b.PutCmd("systemctl", []string{"list-units", "--type=service", "--state=masked", "--plain", "--no-legend", "--no-pager"}, "", 0)
		b.PutCmd("systemd-analyze", []string{"blame", "--no-pager"}, "", 0)
		b.PutCmd("systemctl", []string{"--user", "is-system-running"}, "", 1)
		b.PutCmd("systemctl", []string{"--user", "list-units", "--failed", "--plain", "--no-legend", "--no-pager"}, "", 0)
	})

	// No --network / DSD_ALLOW_NETWORK — the true default state.
	portRaw, err := NewServicesCollector().Collect(context.Background())
	if err != nil {
		t.Fatalf("ServicesCollector.Collect() error: %v", err)
	}
	portInfo := portRaw.(*models.ServicesInfo)
	if len(portInfo.Results) != 1 || portInfo.Results[0].Reachable {
		t.Fatalf("port Results = %+v, want 1 unreachable (gated) result", portInfo.Results)
	}
	if !strings.Contains(portInfo.Results[0].Error, "--network") {
		t.Errorf("port result Error = %q, want it to name --network", portInfo.Results[0].Error)
	}

	deepRaw, err := NewServicesDeepCollector().Collect(context.Background())
	if err != nil {
		t.Fatalf("ServicesDeepCollector.Collect() error: %v", err)
	}
	deepInfo := deepRaw.(*models.ServicesDeepInfo)
	if !deepInfo.FailedUnitsQueried || len(deepInfo.FailedUnits) != 1 {
		t.Fatalf("systemd health = %+v, want FailedUnitsQueried=true with 1 failed unit — "+
			"deep's systemd section must be completely unaffected by the network gate", deepInfo)
	}
	if deepInfo.FailedUnits[0].Name != "postgresql.service" {
		t.Errorf("FailedUnits[0].Name = %q, want postgresql.service", deepInfo.FailedUnits[0].Name)
	}
}

// TestCheckService_ReplayGap guards the "not recorded in replay bundle" path:
// a configured service missing from the cache must surface as an explicit
// WARN, not silently skip or panic.
func TestCheckService_ReplayGap(t *testing.T) {
	withFixtureSource(t, func(_ *source.Bundle) {})
	svc := config.ServiceConfig{Name: "ghost", Host: "127.0.0.1", Port: 9999, Protocol: "tcp"}
	res := checkService(context.Background(), svc)
	if res.Status != "WARN" || res.Error != "not recorded in replay bundle" {
		t.Errorf("checkService(replay gap) = %+v, want WARN/not recorded", res)
	}
	if res.Name != "ghost" || res.Host != "127.0.0.1" || res.Port != 9999 || res.Protocol != "tcp" {
		t.Errorf("checkService(replay gap) identity fields = %+v, want svc echoed back", res)
	}
}

// TestCheckService_CachedHit guards the replay-cache-hit path: a pre-seeded
// cache entry is decoded and returned directly, without any live probe.
func TestCheckService_CachedHit(t *testing.T) {
	// Network is off by default — opt in so this test exercises the live-probe
	// path (the fixture mocks the response, not the gate in front of it).
	t.Setenv("DSD_ALLOW_NETWORK", "1")
	seeded := models.ServiceResult{Name: "db", Host: "10.0.0.5", Port: 5432, Protocol: "tcp", Reachable: true, Status: "OK"}
	seededJSON, err := json.Marshal(seeded)
	if err != nil {
		t.Fatal(err)
	}
	withCombinedFixture(t,
		map[string][]byte{"service/tcp/db/10.0.0.5:5432": seededJSON},
		nil,
		func(_ *source.Bundle) {},
	)
	svc := config.ServiceConfig{Name: "db", Host: "10.0.0.5", Port: 5432, Protocol: "tcp"}
	res := checkService(context.Background(), svc)
	if !res.Reachable || res.Status != "OK" {
		t.Errorf("checkService(cached hit) = %+v, want Reachable=true Status=OK", res)
	}
}

// TestCheckService_LiveComputePath guards the un-cached branch of checkService:
// against the real source.Live (whose Cached always invokes produce, per its
// documented semantics), checkService must fall through to a genuine
// checkServiceLive probe and return its result, not just replay a pre-seeded
// fixture. This is the branch TestCheckService_ReplayGap/CachedHit (both
// against a Replay source) never exercise.
func TestCheckService_LiveComputePath(t *testing.T) {
	// Network is off by default — opt in so this test exercises the live-probe
	// path (a real, unfixtured Live source with an actual local listener).
	t.Setenv("DSD_ALLOW_NETWORK", "1")
	prev := SetSource(source.Live{Exec: nil})
	defer SetSource(prev)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			conn.Close() //nolint:errcheck
		}
	}()
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, perr := strconv.Atoi(portStr)
	if perr != nil {
		t.Fatal(perr)
	}
	svc := config.ServiceConfig{Name: "live-listener", Host: host, Port: port, Protocol: "tcp"}
	res := checkService(context.Background(), svc)
	if !res.Reachable || res.Status != "OK" {
		t.Errorf("checkService(live compute path) = %+v, want Reachable=true Status=OK", res)
	}
}

// TestCheckServiceLive_TCP is a genuine live-network test against a real local
// listener — checkServiceLive dials raw net.Dialer/http.Client with no source
// routing available to fixture, matching the established pattern in
// netaccess_linux_test.go / redis_linux_test.go.
func TestCheckServiceLive_TCP(t *testing.T) {
	t.Parallel()

	t.Run("reachable", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close() //nolint:errcheck
		go func() {
			for {
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				conn.Close() //nolint:errcheck
			}
		}()
		host, portStr, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		port, perr := strconv.Atoi(portStr)
		if perr != nil {
			t.Fatal(perr)
		}
		svc := config.ServiceConfig{Name: "listener", Host: host, Port: port, Protocol: "tcp"}
		res := checkServiceLive(context.Background(), svc)
		if !res.Reachable || res.Status != "OK" {
			t.Errorf("checkServiceLive(reachable tcp) = %+v, want Reachable=true Status=OK", res)
		}
	})

	t.Run("unreachable", func(t *testing.T) {
		t.Parallel()
		host, port := closedLocalPort(t)
		svc := config.ServiceConfig{Name: "closed", Host: host, Port: port, Protocol: "tcp"}
		res := checkServiceLive(context.Background(), svc)
		if res.Reachable || res.Status != "WARN" || res.Error == "" {
			t.Errorf("checkServiceLive(unreachable tcp) = %+v, want Reachable=false Status=WARN with an Error", res)
		}
	})
}

// TestCheckServiceLive_HTTP covers the http/https branch: 200 OK, 500 CRIT,
// and a request-construction error via an invalid host containing whitespace.
func TestCheckServiceLive_HTTP(t *testing.T) {
	t.Parallel()

	t.Run("200 OK", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		port, perr := strconv.Atoi(portStr)
		if perr != nil {
			t.Fatal(perr)
		}
		svc := config.ServiceConfig{Name: "web", Host: host, Port: port, Protocol: "http"}
		res := checkServiceLive(context.Background(), svc)
		if !res.Reachable || res.Status != "OK" || res.StatusCode != 200 {
			t.Errorf("checkServiceLive(200) = %+v, want Reachable=true Status=OK StatusCode=200", res)
		}
	})

	t.Run("500 CRIT", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		port, perr := strconv.Atoi(portStr)
		if perr != nil {
			t.Fatal(perr)
		}
		svc := config.ServiceConfig{Name: "web", Host: host, Port: port, Protocol: "http"}
		res := checkServiceLive(context.Background(), svc)
		if !res.Reachable || res.Status != "CRIT" || res.StatusCode != 500 {
			t.Errorf("checkServiceLive(500) = %+v, want Reachable=true Status=CRIT StatusCode=500", res)
		}
	})

	t.Run("connection refused", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		host, portStr, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = ln.Close()
		port, perr := strconv.Atoi(portStr)
		if perr != nil {
			t.Fatal(perr)
		}
		svc := config.ServiceConfig{Name: "web", Host: host, Port: port, Protocol: "https"}
		res := checkServiceLive(context.Background(), svc)
		if res.Reachable || res.Status != "WARN" || res.Error == "" {
			t.Errorf("checkServiceLive(https connection refused) = %+v, want Reachable=false Status=WARN with an Error", res)
		}
	})
}

// closedLocalPort returns a loopback host and a port nothing is listening on.
// A just-closed ephemeral port can be handed to another parallel test's
// listener before the probe runs (seen as Reachable=true on CI), so each
// candidate is verified with a dial that must be refused before it is used.
func closedLocalPort(t *testing.T) (string, int) {
	t.Helper()
	for range 50 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		host, portStr, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = ln.Close()
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatal(err)
		}
		conn, derr := net.DialTimeout("tcp", net.JoinHostPort(host, portStr), 200*time.Millisecond)
		if derr != nil {
			return host, port // refused: nothing is listening
		}
		_ = conn.Close()
	}
	t.Fatal("could not find a closed loopback port after 50 attempts")
	return "", 0
}
