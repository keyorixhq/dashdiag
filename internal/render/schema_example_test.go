package render

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/keyorixhq/dashdiag/internal/testutil/schemacheck"
)

const schemaExamplePath = "../../schema/example-output.json"

// TestSchemaExampleValidatesAgainstSchema keeps schema/example-output.json
// honest (DD-CONSISTENCY-1 F34: it lacked the required counts, os and verdict
// and carried a v0.1.0 version). It checks the example against the schema's
// required, additionalProperties:false, type and enum rules with the stdlib
// only, matching the approach of schema_sync_test.go.
func TestSchemaExampleValidatesAgainstSchema(t *testing.T) {
	var schema, example any
	for path, dst := range map[string]*any{schemaPath: &schema, schemaExamplePath: &example} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("%s is not valid JSON: %v", path, err)
		}
	}
	for _, e := range schemacheck.Validate(schema.(map[string]any), example, "$") {
		t.Error(e)
	}
}
