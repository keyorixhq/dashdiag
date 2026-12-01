//go:build linux

package collectors

import "testing"

func TestIsBenignKernelErr_AFVsockProbe(t *testing.T) {
	msg := "systemd-ssh-generator[123]: failed to create af_vsock socket, ignoring: address family not supported by protocol"
	if !isBenignKernelErr(msg) {
		t.Error("the systemd-ssh-generator AF_VSOCK probe failure is benign on VMs/containers without vsock")
	}
	if isBenignKernelErr("kernel: out of memory: killed process 1 (x)") {
		t.Error("an OOM kill must never be benign")
	}
}
