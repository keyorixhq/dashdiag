package collectors

import (
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/models"
	"github.com/keyorixhq/dashdiag/internal/source"
)

// DD-AMD-3 item 1: amdgpu RAS counters. Synthetic fixtures in the kernel's
// format (amdgpu_ras.c amdgpu_ras_sysfs_read / amdgpu_ras_sysfs_badpages_read).
// On the measured MI300X VF (amdgpu 7.1.3) every count was 0 and the bad-page
// list empty; the non-zero shapes below are modelled from the format strings.

const rasCard = "/sys/class/drm/card1/device"

// seedRAS records the given ras/ files (name → content) and the glob that
// lists the *_err_count ones. A nil badPages leaves gpu_vram_bad_pages absent.
func seedRAS(b *source.Bundle, errCounts map[string]string, badPages *string) {
	matches := make([]string, 0, len(errCounts))
	for name, data := range errCounts {
		p := rasCard + "/ras/" + name
		matches = append(matches, p)
		if data != "\x00unreadable" {
			b.PutFile(p, []byte(data))
		}
	}
	b.PutGlob(rasCard+"/ras/*_err_count", matches)
	if badPages != nil {
		b.PutFile(rasCard+"/ras/gpu_vram_bad_pages", []byte(*badPages))
	}
}

func u64(v uint64) *uint64  { return &v }
func intp(v int) *int       { return &v }
func strp(s string) *string { return &s }

func TestReadAMDRAS(t *testing.T) {
	tests := []struct {
		name      string
		errCounts map[string]string
		badPages  *string
		want      *models.GPURAS
	}{
		{
			name: "uncorrectable and retired pages",
			errCounts: map[string]string{
				"umc_err_count": "ue: 3\nce: 41\nde: 2\n",
				"gfx_err_count": "ue: 0\nce: 5\n",
			},
			badPages: strp("0x00012345 : 0x00001000 : R\n0x00012346 : 0x00001000 : P\n"),
			want: &models.GPURAS{
				Blocks: []models.GPURASBlock{
					{Block: "gfx", UE: 0, CE: 5},
					{Block: "umc", UE: 3, CE: 41, DE: u64(2)},
				},
				BadPages: intp(2),
			},
		},
		{
			name:      "all zero, as measured on the MI300X VF",
			errCounts: map[string]string{"umc_err_count": "ue: 0\nce: 0\nde: 0\n"},
			badPages:  strp(""),
			want: &models.GPURAS{
				Blocks:   []models.GPURASBlock{{Block: "umc", DE: u64(0)}},
				BadPages: intp(0),
			},
		},
		{
			name: "no ras directory (consumer Radeon)",
			want: nil,
		},
		{
			name:      "listed but unreadable",
			errCounts: map[string]string{"umc_err_count": "\x00unreadable"},
			want:      nil,
		},
		{
			name:      "query currently inaccessible",
			errCounts: map[string]string{"umc_err_count": "Query currently inaccessible\n"},
			want:      &models.GPURAS{Unparsed: []string{"umc_err_count"}},
		},
		{
			name:      "malformed counter and bad-page list",
			errCounts: map[string]string{"sdma_err_count": "ue: lots\nce: 0\n"},
			badPages:  strp("garbage\n"),
			want:      &models.GPURAS{Unparsed: []string{"sdma_err_count", "gpu_vram_bad_pages"}},
		},
		{
			name:      "oversized file is not truncated into a count",
			errCounts: map[string]string{"umc_err_count": "ue: 0\nce: 0\n" + strings.Repeat("x: 1\n", 1000)},
			want:      &models.GPURAS{Unparsed: []string{"umc_err_count"}},
		},
		{
			name:      "block name outside the kernel's charset is skipped",
			errCounts: map[string]string{"Weird Block;rm_err_count": "ue: 9\nce: 9\n"},
			want:      nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := source.NewBundle()
			seedRAS(b, tt.errCounts, tt.badPages)
			got := readAMDRAS(source.NewReplay(b), rasCard)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("readAMDRAS = %s, want %s", rasString(got), rasString(tt.want))
			}
		})
	}
}

// deniedSource returns EACCES for every ras/ file, like a hardened sysfs.
type deniedSource struct{ source.Source }

func (d deniedSource) ReadFile(p string) ([]byte, error) {
	if strings.Contains(p, "/ras/") {
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
	}
	return d.Source.ReadFile(p)
}

func TestReadAMDRAS_PermissionDeniedSaysNothing(t *testing.T) {
	b := source.NewBundle()
	seedRAS(b, map[string]string{"umc_err_count": "ue: 1\nce: 0\n"}, strp(""))
	src := deniedSource{source.NewReplay(b)}
	if _, err := src.ReadFile(rasCard + "/ras/umc_err_count"); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("fixture: want EACCES, got %v", err)
	}
	if got := readAMDRAS(src, rasCard); got != nil {
		t.Errorf("unreadable RAS files must leave RAS nil (never \"0 errors\"), got %s", rasString(got))
	}
}

func rasString(r *models.GPURAS) string {
	if r == nil {
		return "<nil>"
	}
	var sb strings.Builder
	for _, b := range r.Blocks {
		de := "nil"
		if b.DE != nil {
			de = fmt.Sprint(*b.DE)
		}
		fmt.Fprintf(&sb, "%s:ue=%d,ce=%d,de=%s ", b.Block, b.UE, b.CE, de)
	}
	if r.BadPages != nil {
		fmt.Fprintf(&sb, "bad=%d ", *r.BadPages)
	}
	return "{" + sb.String() + "unparsed=" + strings.Join(r.Unparsed, ",") + "}"
}
