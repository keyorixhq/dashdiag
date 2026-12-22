# readonly-observe-oracle.awk — judge an `strace -f -y` log of a dsd run.
#
# Usage:
#   awk -v ALLOW=/tmp/throwaway[:dir...] -v CWD=/tmp/throwaway \
#       -v ALLOWEXEC=<file with one allowed program basename per line> \
#       -v NET=0|1 -v LOOPBACK=0|1 -f readonly-observe-oracle.awk trace.log
#
# Judged (each is a VIOLATION unless allowed):
#   execve of a program whose basename is not listed in ALLOWEXEC
#   open/openat/creat with O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND|O_TMPFILE
#     on a path outside ALLOW
#   unlink/unlinkat/rmdir/mkdir/mkdirat/rename*/truncate/chmod/fchmodat/
#     symlink*/link* with a target path outside ALLOW (both ends for rename/link)
#   connect() to AF_INET/AF_INET6 unless NET=1 (loopback allowed with LOOPBACK=1)
#   ptrace of any kind
# AF_UNIX connects are reported as INFO. Failed calls are still judged: the
# attempt is what is observed. Exit status 1 when any VIOLATION was printed.
#
# Does NOT judge: what is written (content), reads of any file, writes through
# a descriptor inherited from outside, calls strace did not list in its -e set.
BEGIN {
	n = split(ALLOW, a, ":"); na = 0
	for (i = 1; i <= n; i++) if (a[i] != "") allow[++na] = normalize(a[i])
	allow[++na] = "/dev/null"
	if (ALLOWEXEC != "") while ((getline line < ALLOWEXEC) > 0) if (line != "") okexec[line] = 1
	viol = 0; seen = 0
}
function normalize(p,   parts, k, m, out, i, r) {
	m = split(p, parts, "/"); k = 0
	for (i = 1; i <= m; i++) {
		if (parts[i] == "" || parts[i] == ".") continue
		if (parts[i] == "..") { if (k > 0) k--; continue }
		out[++k] = parts[i]
	}
	r = ""
	for (i = 1; i <= k; i++) r = r "/" out[i]
	return (r == "" ? "/" : r)
}
function inside(p,   i) {
	p = normalize(p)
	for (i = 1; i <= na; i++) {
		if (allow[i] == "/") return 1
		if (p == allow[i] || index(p, allow[i] "/") == 1) return 1
	}
	return 0
}
function unq(s) {
	if (substr(s, 1, 1) == "\"") {
		s = substr(s, 2)
		sub(/"(\.\.\.)?$/, "", s)
	}
	gsub(/\\"/, "\"", s); gsub(/\\\\/, "\\", s)
	return s
}
# split top-level comma separated args into global arr[1..nargs]
function tokenize(s,   i, c, depth, instr, cur) {
	nargs = 0; depth = 0; instr = 0; cur = ""
	for (i = 1; i <= length(s); i++) {
		c = substr(s, i, 1)
		if (instr) {
			cur = cur c
			if (c == "\\") { i++; cur = cur substr(s, i, 1) }
			else if (c == "\"") instr = 0
			continue
		}
		if (c == "\"") { instr = 1; cur = cur c; continue }
		if (c == "[" || c == "{" || c == "(" ) depth++
		else if (c == "]" || c == "}" || c == ")") depth--
		else if (c == "<" && i > 1 && substr(s, i - 1, 1) ~ /[0-9DWE]/) { depth++ }
		else if (c == ">" && depth > 0 && substr(s, i + 1, 1) ~ /[,)]|^$/) { depth-- }
		if (c == "," && depth == 0) { args[++nargs] = cur; cur = ""; if (substr(s, i + 1, 1) == " ") i++; continue }
		cur = cur c
	}
	if (cur != "") args[++nargs] = cur
}
function dirOf(tok,   m) {
	if (match(tok, /^[0-9]+<.*>$/)) { m = substr(tok, index(tok, "<") + 1); return substr(m, 1, length(m) - 1) }
	if (match(tok, /^AT_FDCWD<.*>$/)) { m = substr(tok, index(tok, "<") + 1); return substr(m, 1, length(m) - 1) }
	return CWD
}
function resolve(dirtok, name) {
	if (substr(name, 1, 1) == "/") return normalize(name)
	return normalize(dirOf(dirtok) "/" name)
}
function flag(kind, detail) {
	printf "VIOLATION %s %s (pid %s prog %s)\n", kind, detail, pid, (pid in prog ? prog[pid] : "?")
	viol++
}
function checkWrite(kind, p) {
	if (!inside(p)) flag(kind, p)
}
{
	line = $0
	if (line ~ /resumed>/ || line ~ /^\+\+\+/ || line ~ /^---/) next
	pid = "-"
	if (match(line, /^[0-9]+ +/)) { pid = substr(line, 1, RLENGTH - 1); gsub(/ /, "", pid); line = substr(line, RLENGTH + 1) }
	p = index(line, "(")
	if (p < 2) next
	sc = substr(line, 1, p - 1)
	if (sc !~ /^[a-z_0-9]+$/) next
	rest = substr(line, p + 1)
	ret = ""
	q = index(rest, " <unfinished")
	if (q > 0) { body = substr(rest, 1, q - 1) }
	else {
		# split at the LAST ") = "
		last = 0; pos = 1
		while ((r = index(substr(rest, pos), ") = ")) > 0) { last = pos + r - 1; pos = last + 1 }
		if (last == 0) next
		body = substr(rest, 1, last - 1); ret = substr(rest, last + 4)
	}
	tokenize(body)
	seen++
	if (sc == "execve") {
		path = unq(args[1]); b = path; sub(/.*\//, "", b)
		prog[pid] = b
		if (!(b in okexec)) flag("exec-not-allowlisted", path)
		else execs[b]++
	} else if (sc == "open" || sc == "openat" || sc == "creat" || sc == "openat2") {
		if (sc == "openat" || sc == "openat2") { d = args[1]; name = unq(args[2]); fl = args[3] }
		else { d = ""; name = unq(args[1]); fl = args[2] }
		if (sc == "creat") fl = "O_CREAT|O_WRONLY|O_TRUNC"
		if (fl ~ /O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND|O_TMPFILE/) {
			# prefer the resolved path strace printed for the returned fd
			t = ""
			if (match(ret, /^[0-9]+<.*>/)) { t = substr(ret, index(ret, "<") + 1); sub(/>( .*)?$/, "", t) }
			if (t == "") t = resolve(d, name)
			checkWrite("write-open-outside-tmp", t)
		}
	} else if (sc == "unlink" || sc == "rmdir" || sc == "mkdir" || sc == "truncate" || sc == "chmod" || sc == "chown" || sc == "lchown") {
		checkWrite(sc "-outside-tmp", resolve("", unq(args[1])))
	} else if (sc == "unlinkat" || sc == "mkdirat" || sc == "fchmodat" || sc == "fchownat" || sc == "faccessat_write") {
		checkWrite(sc "-outside-tmp", resolve(args[1], unq(args[2])))
	} else if (sc == "rename") {
		checkWrite("rename-src-outside-tmp", resolve("", unq(args[1])))
		checkWrite("rename-dst-outside-tmp", resolve("", unq(args[2])))
	} else if (sc == "renameat" || sc == "renameat2") {
		checkWrite("rename-src-outside-tmp", resolve(args[1], unq(args[2])))
		checkWrite("rename-dst-outside-tmp", resolve(args[3], unq(args[4])))
	} else if (sc == "symlink") {
		checkWrite("symlink-outside-tmp", resolve("", unq(args[2])))
	} else if (sc == "symlinkat") {
		checkWrite("symlink-outside-tmp", resolve(args[2], unq(args[3])))
	} else if (sc == "link") {
		checkWrite("link-src-outside-tmp", resolve("", unq(args[1])))
		checkWrite("link-dst-outside-tmp", resolve("", unq(args[2])))
	} else if (sc == "linkat") {
		checkWrite("link-src-outside-tmp", resolve(args[1], unq(args[2])))
		checkWrite("link-dst-outside-tmp", resolve(args[3], unq(args[4])))
	} else if (sc == "connect") {
		if (body ~ /AF_UNIX/) { printf "INFO connect-unix %s\n", body; unixn++ }
		else if (body ~ /AF_INET6?/) {
			lo = (body ~ /inet_addr\("127\.[0-9.]*"\)/ || body ~ /inet_addr\("0\.0\.0\.0"\)/ || body ~ /"::1"/ || body ~ /AF_INET6, "::",/)
			if (NET != 1 && !(LOOPBACK == 1 && lo)) flag("network-connect", body)
			else printf "INFO connect-inet-enabled %s\n", body
		} else if (body ~ /AF_NETLINK/) { netlink++ }
	} else if (sc == "ptrace") {
		flag("ptrace", body)
	}
}
END {
	printf "SUMMARY syscalls_judged=%d violations=%d unix_connects=%d netlink_connects=%d\n", seen, viol, unixn + 0, netlink + 0
	for (b in execs) printf "EXEC %s x%d\n", b, execs[b]
	exit (viol > 0 ? 1 : 0)
}
