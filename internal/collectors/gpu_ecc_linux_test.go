//go:build linux

package collectors

import (
	"context"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

func TestApplyNvidiaECC(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmd("nvidia-smi", []string{"--query-gpu=index,ecc.mode.current,ecc.mode.pending", "--format=csv,noheader"},
			"0, Disabled, Enabled\n1, [N/A], [N/A]\n", 0)
	})
	info := &models.GPUInfo{Devices: []models.GPUDevice{
		{Index: 0, Vendor: gpuDriverNvidia}, {Index: 1, Vendor: gpuDriverNvidia},
	}}
	applyNvidiaECC(context.Background(), info)
	if info.Devices[0].ECCCurrent != "Disabled" || info.Devices[0].ECCPending != "Enabled" {
		t.Errorf("GPU0 ECC = %q/%q, want Disabled/Enabled", info.Devices[0].ECCCurrent, info.Devices[0].ECCPending)
	}
	if info.Devices[1].ECCCurrent != "" || info.Devices[1].ECCPending != "" {
		t.Errorf("a GPU without ECC must stay empty, got %+v", info.Devices[1])
	}
}

func TestApplyNvidiaECC_QueryFails(t *testing.T) {
	withFixtureSource(t, func(b *source.Bundle) {
		b.PutCmdNotFound("nvidia-smi", []string{"--query-gpu=index,ecc.mode.current,ecc.mode.pending", "--format=csv,noheader"})
	})
	info := &models.GPUInfo{Devices: []models.GPUDevice{{Index: 0, Vendor: gpuDriverNvidia}}}
	applyNvidiaECC(context.Background(), info)
	if info.Devices[0].ECCPending != "" {
		t.Errorf("failed query must leave ECC empty, got %+v", info.Devices[0])
	}
}
