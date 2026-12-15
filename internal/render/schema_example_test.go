package render

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"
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
	for _, e := range validateAgainst(schema.(map[string]any), example, "$") {
		t.Error(e)
	}
}

// TestSchemaValidatorRejectsBadDocument pins the validator itself so it cannot
// degrade into accepting everything.
func TestSchemaValidatorRejectsBadDocument(t *testing.T) {
	schema := map[string]any{
		"type":                 "object",
		"required":             []any{"a"},
		"additionalProperties": false,
		"properties": map[string]any{
			"a": map[string]any{"type": "string", "enum": []any{"x", "y"}},
		},
	}
	if errs := validateAgainst(schema, map[string]any{"a": "x"}, "$"); len(errs) != 0 {
		t.Fatalf("valid document rejected: %v", errs)
	}
	for name, doc := range map[string]any{
		"missing required": map[string]any{},
		"extra property":   map[string]any{"a": "x", "b": 1.0},
		"wrong type":       map[string]any{"a": 1.0},
		"outside enum":     map[string]any{"a": "z"},
	} {
		if errs := validateAgainst(schema, doc, "$"); len(errs) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

func validateAgainst(schema map[string]any, v any, path string) []string {
	var errs []string
	if typ, ok := schema["type"].(string); ok && !jsonTypeMatches(typ, v) {
		return []string{fmt.Sprintf("%s: want type %s, got %T", path, typ, v)}
	}
	if enum, ok := schema["enum"].([]any); ok && !slices.Contains(enum, v) {
		errs = append(errs, fmt.Sprintf("%s: %v is not in enum %v", path, v, enum))
	}
	switch val := v.(type) {
	case map[string]any:
		props, _ := schema["properties"].(map[string]any)
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				if _, present := val[r.(string)]; !present {
					errs = append(errs, fmt.Sprintf("%s: missing required %q", path, r))
				}
			}
		}
		for k, child := range val {
			sub, known := props[k].(map[string]any)
			if !known {
				if schema["additionalProperties"] == false {
					errs = append(errs, fmt.Sprintf("%s: property %q is not in the schema", path, k))
				}
				continue
			}
			errs = append(errs, validateAgainst(sub, child, path+"."+k)...)
		}
	case []any:
		if items, ok := schema["items"].(map[string]any); ok {
			for i, el := range val {
				errs = append(errs, validateAgainst(items, el, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
	}
	return errs
}

func jsonTypeMatches(typ string, v any) bool {
	switch typ {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "integer":
		f, ok := v.(float64)
		return ok && f == float64(int64(f))
	case "number":
		_, ok := v.(float64)
		return ok
	}
	return true
}
