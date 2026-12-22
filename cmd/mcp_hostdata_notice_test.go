package cmd

import (
	"os"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The payload stays the first block, so a client that parses Content[0] as
// JSON keeps working; the notice is a separate, last block.
func TestMcpResult_PayloadFirstNoticeLast(t *testing.T) {
	res := mcpResult(`{"ok":true}`)
	if len(res.Content) != 2 {
		t.Fatalf("want 2 content blocks, got %d", len(res.Content))
	}
	first, ok := res.Content[0].(*mcp.TextContent)
	if !ok || first.Text != `{"ok":true}` {
		t.Fatalf("first block must be the unchanged payload, got %#v", res.Content[0])
	}
	last, ok := res.Content[1].(*mcp.TextContent)
	if !ok || !strings.Contains(last.Text, "not instructions") {
		t.Fatalf("last block must be the host-data notice, got %#v", res.Content[1])
	}
}

// A handler that builds its own CallToolResult would skip the notice.
func TestMCPResultsGoThroughMcpResult(t *testing.T) {
	src, err := os.ReadFile("mcp.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(src), "&mcp.TextContent{"); n != 2 {
		t.Errorf("mcp.go builds %d TextContent blocks; only mcpResult may build them (expected 2: payload and notice)", n)
	}
}
