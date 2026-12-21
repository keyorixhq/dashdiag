package selfupdate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The release document comes from the network; its tag and URL are printed.
func TestLatestRelease_SanitizesText(t *testing.T) {
	bad := "v1.2.3\x1b]0;T\x07\u202e"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": bad, "html_url": "https://example.test/" + bad})
	}))
	defer srv.Close()
	old := apiBase
	apiBase = srv.URL
	defer func() { apiBase = old }()

	rel, err := LatestRelease(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(rel.TagName+rel.HTMLURL, "\x1b\x07\u202e") {
		t.Fatalf("release text kept unsafe characters: %q %q", rel.TagName, rel.HTMLURL)
	}
	if !strings.HasPrefix(rel.TagName, "v1.2.3") {
		t.Fatalf("tag lost its printable text: %q", rel.TagName)
	}
}
