package cmd

import "strings"

// ovalHintLines returns the "where do I get an OVAL feed" guidance for
// `dsd cve info`, specific to the OS family. Pointing a Rocky or Ubuntu host
// at a SUSE download was misleading, so each family gets its own text.
func ovalHintLines(distroID string) []string {
	id := strings.ToLower(strings.TrimSpace(distroID))
	switch {
	case strings.Contains(id, "suse") || id == "sles" || id == "sled" || id == "sle-micro":
		return []string{
			"  Download from SUSE:",
			"    curl -O https://ftp.suse.com/pub/projects/security/oval/suse.linux.enterprise.server.16.xml.bz2",
			"    mkdir -p /var/lib/dsd/oval && mv *.xml.bz2 /var/lib/dsd/oval/",
		}
	case id == "rhel" || id == "centos" || id == "rocky" || id == "almalinux" ||
		id == "fedora" || id == "ol" || id == "amzn":
		return []string{
			"  An OVAL file is optional here: dsd reads security advisories from",
			"  dnf (dnf updateinfo) for live queries.",
			"  For air-gapped scans, Red Hat publishes OVAL at:",
			"    https://www.redhat.com/security/data/oval/",
			"  then: mkdir -p /var/lib/dsd/oval && mv *.xml.bz2 /var/lib/dsd/oval/",
		}
	case id == "ubuntu":
		return []string{
			"  Download from Canonical (pick the file for your release):",
			"    https://security-metadata.canonical.com/oval/",
			"    mkdir -p /var/lib/dsd/oval && mv *.xml.bz2 /var/lib/dsd/oval/",
		}
	case id == "debian":
		return []string{
			"  Download from Debian (pick the file for your release):",
			"    https://www.debian.org/security/oval/",
			"    mkdir -p /var/lib/dsd/oval && mv *.xml.bz2 /var/lib/dsd/oval/",
		}
	default:
		return []string{
			"  No OVAL source is known for this distribution; live package",
			"  manager queries still work without one.",
		}
	}
}
