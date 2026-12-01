//go:build linux

package collectors

import (
	"context"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// smartctlExitSource answers `smartctl --scan-open` cleanly and `smartctl -a`
// with valid JSON but a non-zero exit status (bit 3/4: SMART found errors).
type smartctlExitSource struct {
	source.Source
}

func (smartctlExitSource) Run(_ context.Context, name string, args ...string) (source.Result, error) {
	if name != "smartctl" {
		return source.Result{ExitCode: 127}, nil
	}
	for _, a := range args {
		if a == "--scan-open" {
			return source.Result{Stdout: []byte(`{"devices":[{"name":"/dev/sdb","type":"sat","protocol":"ATA"}]}`)}, nil
		}
	}
	return source.Result{
		Stdout:   []byte(`{"smart_status":{"passed":true},"model_name":"ST4000","device":{"name":"/dev/sdb"}}`),
		ExitCode: 8, // bit 3: SMART status OK but prefail attributes were <= threshold in the past
	}, nil
}

// A drive whose smartctl exit status is non-zero but whose stdout parses must be
// read, not reported as "smartctl failed" (Ryzen HDD, 247 media errors).
func TestCollectSATADrives_NonZeroExitWithJSONIsRead(t *testing.T) {
	defer SetSource(SetSource(smartctlExitSource{}))

	var info models.NVMeInfo
	collectSATADrives(context.Background(), &info)
	if len(info.SATADevices) != 1 {
		t.Fatalf("got %d devices, want 1", len(info.SATADevices))
	}
	d := info.SATADevices[0]
	if strings.Contains(d.Error, "smartctl failed") || d.SmartUnreadReason == "error" {
		t.Errorf("non-zero smartctl exit with parseable JSON was treated as a failed read: %+v", d)
	}
}
