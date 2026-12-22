//go:build linux

package cmd

// DDSCALE-1 item 2 — the fixture scaler.
//
// scaleTree takes the on-disk tree of a recorded bundle (rel path -> bytes, as
// readTree returns it) and returns a tree whose recorded records are replicated
// n times, each copy with a distinct, format-preserving id. n == 1 returns the
// input unchanged. The result loads with source.Load like any recorded bundle.
//
// Record kinds replicated (dimension -> what is cloned, which id differs):
//
//	processes   /proc/<pid>/* files, stats, links, dirs, the /proc listing and
//	            the /proc/[0-9]* glob; pid -> pid + k*scalePidStride
//	units       one row per unit in `systemctl list-units` and
//	            `systemd-analyze blame`; name "x.service" -> "x-sK.service"
//	mounts      /proc/mounts rows (+ statfs/stat records of every mounted path);
//	            mountpoint -> mountpoint + "/sK"
//	disks       /proc/diskstats rows; device name -> name + "zK", minor shifted
//	conns       /proc/net/tcp{,6} rows and the cached gopsutil connection list;
//	            inode / local port shifted
//	interfaces  the cached gopsutil interface list; name -> name + "zK", index shifted
//	modules     /proc/modules rows; module name -> name + "_sK"
//	journal     SYNTHESISED, not cloned: the recording holds no journal text, so
//	            every `journalctl` stdout is replaced by n*scaleJournalBase lines
//	            of the classic short format. Seeds are made up; see the doc.
//
// Not scaled (no records in the golden recording): packages, containers.
//
// WHAT THIS DOES NOT VERIFY: a scaled tree is a plausible shape, not a real
// host. Cloned pids share their parent's comm/limits text, so per-process
// content is uniform; cross-record structure (parent/child links, mount
// nesting, tcp peers) is not rebuilt. It exercises the size of the input, not
// the variety of it.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	scalePidStride   = 1_000_000
	scaleJournalBase = 40
)

var (
	scalePidPathRe = regexp.MustCompile(`^/proc/(\d+)(/.*)?$`)
	scaleUnitRe    = regexp.MustCompile(`^([A-Za-z0-9:_.@\\-]+?)(\.(service|mount|socket|timer|target|path|slice|scope|device|swap|automount))$`)
)

// scalePath returns the pid-shifted form of a /proc/<pid>/... path, or "" when p
// is not under a numeric /proc entry.
func scalePath(p string, k int) string {
	m := scalePidPathRe.FindStringSubmatch(p)
	if m == nil {
		return ""
	}
	pid, _ := strconv.Atoi(m[1])
	return "/proc/" + strconv.Itoa(pid+k*scalePidStride) + m[2]
}

// scaleLines maps a text blob row by row: row(line, k) returns the k-th copy of a
// record line, or ok=false when the line is not a record (header, footer, blank),
// in which case it is kept once as is.
func scaleLines(data []byte, n int, row func(line string, k int) (string, bool)) []byte {
	if n <= 1 {
		return data
	}
	var out bytes.Buffer
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if line == "" {
			continue
		}
		body := strings.TrimSuffix(line, "\n")
		if _, ok := row(body, 0); !ok {
			out.WriteString(line)
			continue
		}
		for k := 0; k < n; k++ {
			s, _ := row(body, k)
			out.WriteString(s)
			out.WriteByte('\n')
		}
	}
	return out.Bytes()
}

func rowUnit(line string, k int) (string, bool) {
	trim := strings.TrimLeft(line, " \t●*")
	f := strings.Fields(trim)
	if len(f) < 2 {
		return "", false
	}
	idx := -1
	for i := 0; i < len(f) && i < 2; i++ { // `list-units`: name first; `blame`: duration then name
		if scaleUnitRe.MatchString(f[i]) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return "", false
	}
	if k == 0 {
		return line, true
	}
	m := scaleUnitRe.FindStringSubmatch(f[idx])
	return strings.Replace(line, f[idx], fmt.Sprintf("%s-s%d%s", m[1], k, m[2]), 1), true
}

func rowMount(line string, k int) (string, bool) {
	f := strings.Fields(line)
	if len(f) < 6 {
		return "", false
	}
	if k == 0 {
		return line, true
	}
	mp := strings.TrimSuffix(f[1], "/")
	f[1] = fmt.Sprintf("%s/s%d", mp, k)
	return strings.Join(f, " "), true
}

func rowDisk(line string, k int) (string, bool) {
	f := strings.Fields(line)
	if len(f) < 14 {
		return "", false
	}
	if k == 0 {
		return line, true
	}
	minor, _ := strconv.Atoi(f[1])
	f[1] = strconv.Itoa(minor + k*4096)
	f[2] = fmt.Sprintf("%sz%d", f[2], k)
	return strings.Join(f, " "), true
}

func rowModule(line string, k int) (string, bool) {
	f := strings.Fields(line)
	if len(f) < 6 {
		return "", false
	}
	if k == 0 {
		return line, true
	}
	f[0] = fmt.Sprintf("%s_s%d", f[0], k)
	return strings.Join(f, " "), true
}

func rowTCP(line string, k int) (string, bool) {
	f := strings.Fields(line)
	if len(f) < 10 || !strings.HasSuffix(f[0], ":") {
		return "", false
	}
	if k == 0 {
		return line, true
	}
	if i := strings.LastIndexByte(f[1], ':'); i >= 0 { // local port, wraps within 16 bits
		if p, err := strconv.ParseUint(f[1][i+1:], 16, 32); err == nil {
			f[1] = fmt.Sprintf("%s:%04X", f[1][:i], (int(p)+k)&0xFFFF)
		}
	}
	if ino, err := strconv.Atoi(f[9]); err == nil {
		f[9] = strconv.Itoa(ino + k*scalePidStride)
	}
	return strings.Join(f, " "), true
}

// scaleJSONArray clones every element of a JSON array n times via shift.
func scaleJSONArray(data []byte, n int, shift func(el map[string]any, k int)) []byte {
	var arr []map[string]any
	if n <= 1 || json.Unmarshal(data, &arr) != nil {
		return data
	}
	out := make([]map[string]any, 0, len(arr)*n)
	for k := 0; k < n; k++ {
		for _, el := range arr {
			b, _ := json.Marshal(el)
			var c map[string]any
			_ = json.Unmarshal(b, &c)
			if k > 0 {
				shift(c, k)
			}
			out = append(out, c)
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return data
	}
	return b
}

func shiftConn(el map[string]any, k int) {
	if la, ok := el["localaddr"].(map[string]any); ok {
		if p, ok := la["port"].(float64); ok {
			la["port"] = float64((int(p) + k) & 0xFFFF)
		}
	}
}

func shiftIface(el map[string]any, k int) {
	if s, ok := el["name"].(string); ok {
		el["name"] = fmt.Sprintf("%sz%d", s, k)
	}
	if i, ok := el["index"].(float64); ok {
		el["index"] = i + float64(k*4096)
	}
}

func scaleJournal(n int) []byte {
	var b bytes.Buffer
	for i := 0; i < n*scaleJournalBase; i++ {
		fmt.Fprintf(&b, "Jun 28 18:%02d:%02d host sshd[%d]: Failed password for invalid user u%d from 192.0.2.%d port %d ssh2\n",
			(i/60)%60, i%60, 1000+i, i, i%250+1, 20000+i%40000)
	}
	return b.Bytes()
}

// scaleTree is the scaler. base is not modified.
func scaleTree(base map[string][]byte, n int) map[string][]byte {
	if n <= 1 {
		return base
	}
	tree := make(map[string][]byte, len(base))
	for k, v := range base {
		tree[k] = v
	}

	// --- files/index.json: path-keyed blobs.
	var files []map[string]any
	scaleMustJSON(base["files/index.json"], &files)
	for _, e := range append([]map[string]any(nil), files...) {
		path, _ := e["path"].(string)
		blob, _ := e["blob"].(string)
		var rewrite func([]byte) []byte
		switch {
		case path == "/proc/mounts":
			rewrite = func(d []byte) []byte { return scaleLines(d, n, rowMount) }
		case path == "/proc/diskstats":
			rewrite = func(d []byte) []byte { return scaleLines(d, n, rowDisk) }
		case path == "/proc/modules":
			rewrite = func(d []byte) []byte { return scaleLines(d, n, rowModule) }
		case path == "/proc/net/tcp" || path == "/proc/net/tcp6":
			rewrite = func(d []byte) []byte { return scaleLines(d, n, rowTCP) }
		case path == cacheKeyPrefixSentinel+"gopsutil/net/connections/tcp":
			rewrite = func(d []byte) []byte { return scaleJSONArray(d, n, shiftConn) }
		case path == cacheKeyPrefixSentinel+"gopsutil/net/interfaces":
			rewrite = func(d []byte) []byte { return scaleJSONArray(d, n, shiftIface) }
		}
		if rewrite != nil && blob != "" {
			tree[blob] = rewrite(base[blob])
			continue
		}
		// processes: clone each /proc/<pid>/... entry n-1 more times.
		if m := scalePidPathRe.FindStringSubmatch(path); m != nil && blob != "" {
			for k := 1; k < n; k++ {
				c := scaleCloneMap(e)
				c["path"] = scalePath(path, k)
				nb := fmt.Sprintf("files/blobs/s%d-%s", k, strings.TrimPrefix(blob, "files/blobs/"))
				c["blob"] = nb
				data := base[blob]
				if m[2] == "/stat" { // first field is the pid
					pid, _ := strconv.Atoi(m[1])
					if i := bytes.IndexByte(data, ' '); i > 0 {
						data = append([]byte(strconv.Itoa(pid+k*scalePidStride)), data[i:]...)
					}
				}
				tree[nb] = data
				files = append(files, c)
			}
		}
	}
	tree["files/index.json"] = scaleMustMarshal(files)

	// --- commands/index.json: unit and journal rows.
	var cmds []map[string]any
	scaleMustJSON(base["commands/index.json"], &cmds)
	for _, e := range cmds {
		argv, _ := e["argv"].([]any)
		stdout, _ := e["stdout"].(string)
		if len(argv) == 0 || stdout == "" {
			continue
		}
		a0, _ := argv[0].(string)
		a1 := ""
		if len(argv) > 1 {
			a1, _ = argv[1].(string)
		}
		switch {
		case a0 == "systemctl" && a1 == "list-units", a0 == "systemd-analyze" && a1 == "blame":
			tree[stdout] = scaleLines(base[stdout], n, rowUnit)
		case a0 == "journalctl" && a1 != "--list-boots":
			tree[stdout] = scaleJournal(n)
		}
	}

	// --- dirs.json / globs.json: pid names and paths.
	var dirs map[string][]string
	scaleMustJSON(base["dirs.json"], &dirs)
	newDirs := map[string][]string{}
	for d, names := range dirs {
		newDirs[d] = names
		if d == "/proc" {
			out := append([]string(nil), names...)
			for _, nm := range names {
				if pid, err := strconv.Atoi(nm); err == nil {
					for k := 1; k < n; k++ {
						out = append(out, strconv.Itoa(pid+k*scalePidStride))
					}
				}
			}
			newDirs[d] = out
		} else if strings.HasPrefix(d, "/proc/") {
			for k := 1; k < n; k++ {
				if nd := scalePath(d, k); nd != "" {
					newDirs[nd] = names
				}
			}
		}
	}
	tree["dirs.json"] = scaleMustMarshal(newDirs)

	var globs map[string][]string
	scaleMustJSON(base["globs.json"], &globs)
	for pat, ms := range globs {
		var out []string
		out = append(out, ms...)
		for _, m := range ms {
			for k := 1; k < n; k++ {
				if nm := scalePath(m, k); nm != "" {
					out = append(out, nm)
				}
			}
		}
		globs[pat] = out
	}
	tree["globs.json"] = scaleMustMarshal(globs)

	// --- stats / links / statfs: pid paths and mounted paths.
	for _, name := range []string{"stats.json", "links.json"} {
		var recs []map[string]any
		scaleMustJSON(base[name], &recs)
		for _, r := range append([]map[string]any(nil), recs...) {
			p, _ := r["path"].(string)
			for k := 1; k < n; k++ {
				if np := scalePath(p, k); np != "" {
					c := scaleCloneMap(r)
					c["path"] = np
					recs = append(recs, c)
				}
			}
		}
		tree[name] = scaleMustMarshal(recs)
	}
	var sfs []map[string]any
	scaleMustJSON(base["statfs.json"], &sfs)
	for _, r := range append([]map[string]any(nil), sfs...) {
		p, _ := r["path"].(string)
		for k := 1; k < n; k++ {
			c := scaleCloneMap(r)
			c["path"] = fmt.Sprintf("%s/s%d", strings.TrimSuffix(p, "/"), k)
			sfs = append(sfs, c)
		}
	}
	tree["statfs.json"] = scaleMustMarshal(sfs)
	return tree
}

func scaleCloneMap(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var c map[string]any
	_ = json.Unmarshal(b, &c)
	return c
}

func scaleMustJSON(b []byte, v any) {
	if len(b) == 0 {
		return
	}
	if err := json.Unmarshal(b, v); err != nil {
		panic(err)
	}
}

func scaleMustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
