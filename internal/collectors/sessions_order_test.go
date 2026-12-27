package collectors

import (
	"reflect"
	"sort"
	"testing"
)

// UniqueIPs is built from a map; its order must not change from run to run.
func TestParseSessionsUniqueIPsSorted(t *testing.T) {
	t.Parallel()
	out := "" +
		"a        pts/0    10.0.0.9         14:00    1.00s  0.10s  0.05s  -bash\n" +
		"b        pts/1    10.0.0.2         14:01    1.00s  0.10s  0.05s  -bash\n" +
		"c        pts/2    192.168.1.7      14:02    1.00s  0.10s  0.05s  -bash\n" +
		"d        pts/3    10.0.0.2         14:03    1.00s  0.10s  0.05s  -bash\n" +
		"e        pts/4    172.16.0.1       14:04    1.00s  0.10s  0.05s  -bash\n" +
		"f        pts/5    workstation      14:05    1.00s  0.10s  0.05s  -bash\n"
	want := []string{"10.0.0.2", "10.0.0.9", "172.16.0.1", "192.168.1.7", "workstation"}
	for i := 0; i < 50; i++ {
		got := parseSessions(out).UniqueIPs
		if !sort.StringsAreSorted(got) || !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d: UniqueIPs = %v, want %v", i, got, want)
		}
	}
}
