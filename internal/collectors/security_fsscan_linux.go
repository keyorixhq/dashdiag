//go:build linux

package collectors

import (
	"os"
	"path/filepath"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// Bounds for the read-only filesystem exposure scan (SUID + world-writable
// files). The walk goes through the active source so capture/replay reproduces
// it; the budget and depth caps keep a pathological tree (huge /home, deep
// build caches) from stalling `dsd security`.
const (
	fsScanEntryBudget = 40000
	fsScanMaxDepth    = 8
	fsScanMaxFindings = 50
)

// SystemSUIDScanDirs are system binary directories scanned flat (non-recursive)
// for SUID files whose name is not a standard distro SUID tool. Exported so tests
// can redirect the scan.
var SystemSUIDScanDirs = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}

// WorldWritableScanRoots are trees where a world-writable regular file is a
// privilege-escalation vector (config read by root, binaries run by root).
var WorldWritableScanRoots = []string{"/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/local/etc"}

// standardSUIDNames are SUID tools shipped by mainstream distros; matched by
// basename inside SystemSUIDScanDirs only.
var standardSUIDNames = map[string]bool{
	"sudo": true, "sudoedit": true, "su": true, "passwd": true, "newgrp": true, "chsh": true,
	"chfn": true, "gpasswd": true, "mount": true, "umount": true, "ping": true, "ping6": true,
	"fusermount": true, "fusermount3": true, "pkexec": true, "crontab": true, "at": true,
	"chage": true, "expiry": true, "unix_chkpwd": true, "unix_update": true, "pam_timestamp_check": true,
	"ssh-keysign": true, "Xorg.wrap": true, "mount.nfs": true, "mount.cifs": true, "umount.nfs": true,
	"userhelper": true, "staprun": true, "ksu": true, "wall": true, "write": true, "newuidmap": true,
	"newgidmap": true, "dotlockfile": true, "lockfile": true, "traceroute6.iputils": true,
	"polkit-agent-helper-1": true, "dbus-daemon-launch-helper": true, "chromium-sandbox": true,
	"mount.ecryptfs_private": true, "pppd": true, "doas": true, "ntfs-3g": true, "mount.davfs": true,
	"vmware-user-suid-wrapper": true, "usernetctl": true, "mtr-packet": true, "sg": true,
}

// walkSUIDDirBudget is walkSUIDDir with depth and entry-budget bounds.
func walkSUIDDirBudget(dir string, depth int, budget *int, info *models.SecurityInfo) {
	if depth > fsScanMaxDepth || *budget <= 0 {
		return
	}
	entries, err := readDirEntries(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if *budget <= 0 {
			return
		}
		*budget--
		path := filepath.Join(dir, e.Name())
		if e.IsDir() {
			walkSUIDDirBudget(path, depth+1, budget, info)
			continue
		}
		fi, err := statFile(path)
		if err != nil {
			continue
		}
		if fi.Mode&os.ModeSetuid != 0 && !knownSUIDBinaries[path] {
			info.SUIDBinaries = append(info.SUIDBinaries, path)
		}
	}
}

// scanSystemSUIDs flags SUID files in the system bin dirs that are not a standard
// distro SUID tool (e.g. a planted /usr/bin/foo, or a copied shell).
func scanSystemSUIDs(budget *int, info *models.SecurityInfo) {
	for _, dir := range SystemSUIDScanDirs {
		if _, err := readLink(dir); err == nil {
			continue // /bin -> usr/bin on merged-usr: already covered
		}
		names, err := readDirNames(dir)
		if err != nil {
			continue
		}
		for _, name := range names {
			if *budget <= 0 {
				return
			}
			*budget--
			if standardSUIDNames[name] {
				continue
			}
			path := filepath.Join(dir, name)
			fi, err := statFile(path)
			if err != nil {
				continue
			}
			if fi.Mode&os.ModeSetuid != 0 && fi.Mode&os.ModeType == 0 && !knownSUIDBinaries[path] {
				info.SUIDBinaries = append(info.SUIDBinaries, path)
			}
		}
	}
}

// findWorldWritableFiles records world-writable regular files under
// WorldWritableScanRoots (symlinks are skipped: their target is judged on its own).
func findWorldWritableFiles(budget *int, info *models.SecurityInfo) {
	for _, root := range WorldWritableScanRoots {
		if _, err := readLink(root); err == nil {
			continue
		}
		walkWorldWritable(root, 0, budget, info)
	}
}

func walkWorldWritable(dir string, depth int, budget *int, info *models.SecurityInfo) {
	if depth > fsScanMaxDepth || *budget <= 0 || len(info.WorldWritableFiles) >= fsScanMaxFindings {
		return
	}
	entries, err := readDirEntries(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if *budget <= 0 || len(info.WorldWritableFiles) >= fsScanMaxFindings {
			return
		}
		*budget--
		path := filepath.Join(dir, e.Name())
		if e.IsDir() {
			if _, err := readLink(path); err != nil { // never follow dir symlinks
				walkWorldWritable(path, depth+1, budget, info)
			}
			continue
		}
		fi, err := statFile(path)
		if err != nil || fi.Mode&os.ModeType != 0 || fi.Mode&0002 == 0 {
			continue
		}
		if _, err := readLink(path); err == nil {
			continue // symlink: stat followed it; judge the target itself
		}
		info.WorldWritableFiles = append(info.WorldWritableFiles, path)
	}
}
