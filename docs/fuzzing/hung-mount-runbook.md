# Runbook: a real hung mount (manual, throwaway VM or container only)

Purpose: confirm on a real kernel what the in-process deadline oracle can only
simulate: a collector that touches a filesystem which never answers must not stall
the whole run, and must be reported as not verified, not healthy.

This is a runbook. Nothing in the repository creates a mount. Do not run it on a
workstation, a shared host, or anything you care about: a hung mount can leave
processes in uninterruptible sleep that only a reboot clears.

## Environment

- A disposable VM (preferred) or a privileged container you can destroy. Snapshot
  it first. No production data, no shared mounts.
- A built `dsd` binary and root inside the VM.
- A second terminal with a timeout wrapper: every command below is run with
  `timeout`, so the shell is not lost.

## Case A: FUSE mount that never replies

1. Install FUSE (`fuse3`, `python3-fusepy` or any FUSE library).
2. Write a FUSE filesystem whose `getattr`, `statfs` and `readdir` callbacks sleep
   forever (a loop on a never-set event). Mount it on `/mnt/hung-fuse` in the
   background.
3. Check that it hangs: `timeout 5 stat /mnt/hung-fuse` ends by timeout, not by
   result.
4. Run `timeout 120 dsd health --json > out.json; echo $?` and note the wall time.
5. Cleanup: `fusermount3 -u -z /mnt/hung-fuse`, then kill the FUSE process.

## Case B: NFS server that stops answering

1. In the VM, export a directory over NFS from a second VM (or the same VM over
   loopback), mount it with `-o hard,timeo=600,retrans=2` on `/mnt/hung-nfs`.
2. Make the server unreachable: stop the NFS server or add a firewall rule on the
   VM that drops traffic to the server address.
3. Check: `timeout 5 stat /mnt/hung-nfs` ends by timeout.
4. Run `timeout 120 dsd health --json > out.json; echo $?`.
5. Cleanup: restore traffic, `umount -f -l /mnt/hung-nfs`, or reboot the VM.

## What must happen

- `dsd` returns well inside the limit: about the longest collector timeout plus
  half a second, not 120 s. A run that only ends by the outer `timeout` is a
  failure.
- The exit status is not the status of a healthy host, and `out.json` is valid.
- Every collector that does not touch the mount reports the same result as on the
  same VM without the hung mount (compare with a run taken before step 1).
- The collector that touches the mount reports an error wrapping a timeout and no
  data; the report shows an unverified item for it, never OK.
- Disk and mount checks must not mark the hung mount as healthy or silently omit
  it.
- After the run, `dsd` has no children left (`pgrep -P` of its pid) and a second
  run behaves the same way (abandoned goroutines are bounded, one per stuck
  call).
- The probe processes of the kernel (D state) may remain; that is the kernel's
  business, and they go away when the mount is cleaned up.

## Record

Wall time, exit status, which collectors reported timed-out, anything that stayed
after the run. File a defect for any collector that blocks the run or reports
healthy.
