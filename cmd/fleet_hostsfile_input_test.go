package cmd

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func hostsFrom(t *testing.T, body string) ([]string, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return resolveHosts(nil, p)
}

func TestResolveHosts_BOMAndTrailingComment(t *testing.T) {
	t.Parallel()
	got, err := hostsFrom(t, "\ufeffweb1\r\nweb2 # db\r\nweb3\t# tab\n# whole line\n  \nweb4\n")
	if err != nil {
		t.Fatalf("resolveHosts: %v", err)
	}
	if want := []string{"web1", "web2", "web3", "web4"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// Does not fire: a '#' inside a name is not a comment, and a file without a BOM is unchanged.
func TestResolveHosts_HashInsideEntryIsNotAComment(t *testing.T) {
	t.Parallel()
	// kept whole, so host validation rejects it; never silently cut to "web"
	if got, err := hostsFrom(t, "web#1\n"); err != nil || !slices.Equal(got, []string{"web#1"}) {
		t.Fatalf("got %q, %v; want web#1 kept whole", got, err)
	}
	got, err := hostsFrom(t, "root@web1\n10.0.0.2\n")
	if err != nil || !slices.Equal(got, []string{"root@web1", "10.0.0.2"}) {
		t.Fatalf("got %q, %v", got, err)
	}
}
