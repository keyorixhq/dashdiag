package cmd

import (
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// Golden-output test for migrate.go's printMigrationReadiness (plain data, no
// I/O). No t.Parallel() (corrupts captureStdout's shared os.Stdout swap).

func TestPrintMigrationReadiness(t *testing.T) {
	clean := captureStdout(t, func() { printMigrationReadiness("/tmp/baseline.tar.gz", nil) })
	if !strings.Contains(clean, "clean source") {
		t.Errorf("no insights should read as a clean source, got:\n%s", clean)
	}

	warnOnly := captureStdout(t, func() {
		printMigrationReadiness("/tmp/baseline.tar.gz", []models.Insight{{Level: "WARN"}})
	})
	if !strings.Contains(warnOnly, "OK to migrate") {
		t.Errorf("warnings only (no critical) should still say OK to migrate, got:\n%s", warnOnly)
	}

	critical := captureStdout(t, func() {
		printMigrationReadiness("/tmp/baseline.tar.gz", []models.Insight{{Level: "CRIT"}, {Level: "WARN"}})
	})
	if !strings.Contains(critical, "1 critical, 1 warning") {
		t.Errorf("critical + warning counts should both be shown, got:\n%s", critical)
	}
	if !strings.Contains(critical, "Resolve the critical issues BEFORE migrating") {
		t.Errorf("a critical issue should recommend resolving it before migrating, got:\n%s", critical)
	}
}

func TestMigrateFetchHint(t *testing.T) {
	restricted := strings.Join(migrateFetchHint("/tmp/dsd-migrate-baseline-h.tar.gz", true), "\n")
	for _, want := range []string{"0600", "Permission denied", "scp root@<this-host>:'/tmp/dsd-migrate-baseline-h.tar.gz'", "sudo cp '/tmp/dsd-migrate-baseline-h.tar.gz' ~/", "sudo chown"} {
		if !strings.Contains(restricted, want) {
			t.Errorf("restricted hint missing %q:\n%s", want, restricted)
		}
	}
	open := strings.Join(migrateFetchHint("/tmp/b.tar.gz", false), "\n")
	if strings.Contains(open, "sudo") || !strings.Contains(open, "scp ") {
		t.Errorf("readable bundle needs only a plain scp hint, got:\n%s", open)
	}
	// A path with a quote must not break out of the quoting.
	if q := strings.Join(migrateFetchHint("/tmp/a'b.tar.gz", true), "\n"); !strings.Contains(q, `'/tmp/a'\''b.tar.gz'`) {
		t.Errorf("single quote not escaped:\n%s", q)
	}
}

func TestBundleRestricted(t *testing.T) {
	dir := t.TempDir()
	priv, pub := dir+"/priv", dir+"/pub"
	if err := os.WriteFile(priv, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pub, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !bundleRestricted(priv) || bundleRestricted(pub) || !bundleRestricted(dir+"/missing") {
		t.Errorf("restricted: priv=%v pub=%v missing=%v", bundleRestricted(priv), bundleRestricted(pub), bundleRestricted(dir+"/missing"))
	}
}
