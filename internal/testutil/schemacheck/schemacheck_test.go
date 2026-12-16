package schemacheck

import "testing"

// TestValidatorRejectsBadDocument pins the validator itself so it cannot
// degrade into accepting everything.
func TestValidatorRejectsBadDocument(t *testing.T) {
	schema := map[string]any{
		"type":                 "object",
		"required":             []any{"a"},
		"additionalProperties": false,
		"properties": map[string]any{
			"a": map[string]any{"type": "string", "enum": []any{"x", "y"}},
			"b": map[string]any{"type": "boolean"},
		},
	}
	if errs := Validate(schema, map[string]any{"a": "x", "b": true}, "$"); len(errs) != 0 {
		t.Fatalf("valid document rejected: %v", errs)
	}
	for name, doc := range map[string]any{
		"missing required": map[string]any{},
		"extra property":   map[string]any{"a": "x", "c": 1.0},
		"wrong type":       map[string]any{"a": 1.0},
		"outside enum":     map[string]any{"a": "z"},
		"wrong bool type":  map[string]any{"a": "x", "b": "yes"},
	} {
		if errs := Validate(schema, doc, "$"); len(errs) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}
