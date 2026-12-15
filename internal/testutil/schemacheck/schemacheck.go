// Package schemacheck is the stdlib-only JSON-Schema subset validator the
// output-contract tests share (internal/render's schema sync/example tests and
// cmd's `dsd demo --json` test). It understands exactly what
// schema/dsd-output.json uses: type, enum, required, properties, items and
// additionalProperties:false. It is test support, not a general validator.
package schemacheck

import (
	"fmt"
	"slices"
)

// Validate checks v (a value decoded with encoding/json into any) against
// schema and returns one message per violation, each prefixed with its JSON
// path starting at path (use "$").
func Validate(schema map[string]any, v any, path string) []string {
	var errs []string
	if typ, ok := schema["type"].(string); ok && !typeMatches(typ, v) {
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
			errs = append(errs, Validate(sub, child, path+"."+k)...)
		}
	case []any:
		if items, ok := schema["items"].(map[string]any); ok {
			for i, el := range val {
				errs = append(errs, Validate(items, el, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
	}
	return errs
}

func typeMatches(typ string, v any) bool {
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
