//go:build linux

package cvedata

import (
	"context"
	"testing"
)

const ubuntuCheckCVEFeed = `<?xml version="1.0"?>
<oval_definitions>
  <definitions>
    <definition class="vulnerability">
      <metadata>
        <reference source="CVE" ref_id="CVE-2032-0001"/>
        <advisory><severity>high</severity></advisory>
      </metadata>
      <criteria>
        <criterion comment="bash DPKG is earlier than 5.0"/>
      </criteria>
    </definition>
  </definitions>
</oval_definitions>`

// Not t.Parallel(): fakeDpkgQuery swaps the package-level resolveDpkgQuery seam.
func TestCheckCVEFromUbuntuOVAL(t *testing.T) {
	path := writeFixture(t, "ubuntu-check-cve.xml", ubuntuCheckCVEFeed)

	t.Run("vulnerable", func(t *testing.T) {
		fakeDpkgQuery(t, "bash\t1.0")
		res, err := checkCVEFromUbuntuOVAL(context.Background(), path, "CVE-2032-0001")
		if err != nil {
			t.Fatalf("checkCVEFromUbuntuOVAL: %v", err)
		}
		if !res.Found || res.Severity == "" {
			t.Fatalf("want Found with a severity, got %+v", res)
		}
		if len(res.Packages) != 1 || res.Packages[0].Name != "bash" ||
			res.Packages[0].Installed != "1.0" || res.Packages[0].FixedIn != "5.0" {
			t.Errorf("Packages = %+v, want bash 1.0 -> fixed in 5.0", res.Packages)
		}
	})

	t.Run("patched", func(t *testing.T) {
		fakeDpkgQuery(t, "bash\t5.2.15-2")
		res, err := checkCVEFromUbuntuOVAL(context.Background(), path, "CVE-2032-0001")
		if err != nil {
			t.Fatalf("checkCVEFromUbuntuOVAL: %v", err)
		}
		if !res.Found || len(res.Packages) != 0 {
			t.Errorf("a patched package must be Found with no vulnerable packages, got %+v", res)
		}
	})

	t.Run("unknown CVE", func(t *testing.T) {
		fakeDpkgQuery(t, "bash\t1.0")
		res, err := checkCVEFromUbuntuOVAL(context.Background(), path, "CVE-1999-0000")
		if err != nil {
			t.Fatalf("checkCVEFromUbuntuOVAL: %v", err)
		}
		if res.Found || res.CVE != "CVE-1999-0000" {
			t.Errorf("an unlisted CVE must come back not Found, got %+v", res)
		}
	})

	t.Run("unreadable feed", func(t *testing.T) {
		if _, err := checkCVEFromUbuntuOVAL(context.Background(), path+".missing", "CVE-2032-0001"); err == nil {
			t.Error("a missing OVAL file must return an error")
		}
	})
}
