//go:build !linux

package collectors

import (
	"context"
	"time"

	"github.com/keyorixhq/dashdiag/internal/models"
)

// CgroupMemoryCollector is Linux-only (cgroup v2); elsewhere it reports
// Available=false so the row stays hidden.
type CgroupMemoryCollector struct{}

func NewCgroupMemoryCollector() *CgroupMemoryCollector  { return &CgroupMemoryCollector{} }
func (c *CgroupMemoryCollector) Name() string           { return "CgroupMemory" }
func (c *CgroupMemoryCollector) Timeout() time.Duration { return 3 * time.Second }

func (c *CgroupMemoryCollector) Collect(_ context.Context) (any, error) {
	return &models.CgroupMemoryInfo{Available: false}, nil
}
