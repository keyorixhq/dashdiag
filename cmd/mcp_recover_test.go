package cmd

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// A panic inside a tool handler must come back as a tool error: the MCP SDK runs
// handlers on their own goroutines and does not recover.
func TestMCPRecover_PanicBecomesError(t *testing.T) {
	run := func() (err error) {
		defer mcpRecover(&err)
		panic("boom: secret-looking detail")
	}
	err := run()
	if err == nil {
		t.Fatal("panic was swallowed without an error")
	}
	if strings.Contains(err.Error(), "boom") {
		t.Errorf("panic value leaked into the client-visible error: %v", err)
	}
	ok := func() (err error) {
		defer mcpRecover(&err)
		return nil
	}
	if err := ok(); err != nil {
		t.Errorf("no panic, got error %v", err)
	}
}

// Every registered tool handler must install the recover.
func TestMCPRecover_EveryHandlerInstallsIt(t *testing.T) {
	src, err := os.ReadFile("mcp.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	for _, h := range []string{"toolHealth", "toolCapture", "toolReplay", "toolDiff", "toolShare"} {
		re := regexp.MustCompile(`func ` + h + `\([^{]*\{\n\tdefer mcpRecover\(&err\)\n`)
		if !re.MatchString(s) {
			t.Errorf("%s does not start with defer mcpRecover(&err)", h)
		}
	}
}
