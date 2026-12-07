package postgresql

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/free5gc/nrf/internal/logger"
)

// sqlFilter builds SQL over JSONB with bound values and bound JSON paths. It
// never interpolates user data into SQL, including nested element predicates.
type sqlFilter struct {
	args    []interface{}
	aliases int
	err     error
}

func (f *sqlFilter) bind(v interface{}) string {
	f.args = append(f.args, v)
	return fmt.Sprintf("$%d", len(f.args))
}

func (f *sqlFilter) jsonValue(v interface{}) string {
	raw, err := json.Marshal(v)
	if err != nil {
		f.err = err
		raw = []byte("null")
	}
	return f.bind(string(raw)) + "::jsonb"
}

func (f *sqlFilter) alias() string {
	f.aliases++
	return fmt.Sprintf("v%d", f.aliases)
}

func (f *sqlFilter) values(root, path string) string {
	p := "lax $"
	for _, key := range strings.Split(path, ".") {
		raw, err := json.Marshal(key)
		if err != nil {
			f.err = err
			return "jsonb_path_query(" + root + ", '$')"
		}
		p += "." + string(raw)
	}
	return "jsonb_path_query(" + root + ", " + f.bind(p) + "::jsonpath)"
}

func jsonArray(value string) string {
	return "jsonb_array_elements(CASE WHEN jsonb_typeof(" + value + ") = 'array' THEN " + value + " ELSE '[]'::jsonb END)"
}

func (f *sqlFilter) equal(root, path string, v interface{}) string {
	value := f.jsonValue(v)
	alias := f.alias()
	predicate := "EXISTS(SELECT 1 FROM " + f.values(root, path) + " AS " + alias + "(value) WHERE " +
		alias + ".value = " + value + " OR EXISTS(SELECT 1 FROM " + jsonArray(alias+".value") +
		" AS element(value) WHERE element.value = " + value + "))"
	if v == nil {
		return or(predicate, f.missing(root, path))
	}
	return predicate
}

func (f *sqlFilter) exists(root, path string) string {
	return "EXISTS(SELECT 1 FROM " + f.values(root, path) + ")"
}

func (f *sqlFilter) missing(root, path string) string { return "NOT " + f.exists(root, path) }

func (f *sqlFilter) elem(root, path string, condition func(string) string) string {
	alias, element := f.alias(), f.alias()
	values := f.values(root, path)
	predicate := condition(element + ".value")
	return "EXISTS(SELECT 1 FROM " + values + " AS " + alias + "(value) CROSS JOIN LATERAL " +
		jsonArray(alias+".value") + " AS " + element + "(value) WHERE " + predicate + ")"
}

func (f *sqlFilter) oneOf(root, path string, values []string) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, f.equal(root, path, value))
	}
	return or(parts...)
}

func (f *sqlFilter) optional(root, path string, value interface{}) string {
	return or(f.equal(root, path, value), f.missing(root, path))
}

func (f *sqlFilter) fields(root string, fields map[string]interface{}) string {
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, f.equal(root, key, fields[key]))
	}
	return and(parts...)
}

func (f *sqlFilter) inRange(root, path, low, high string) string {
	return f.elem(root, path, func(element string) string {
		// JSONB strings compare lexically, matching the existing string ranges.
		return and(f.compare(element, "start", "<=", low), f.compare(element, "end", ">=", high))
	})
}

func (f *sqlFilter) compare(root, path, op string, v interface{}) string {
	alias := f.alias()
	value := f.jsonValue(v)
	return "EXISTS(SELECT 1 FROM " + f.values(root, path) + " AS " + alias + "(value) WHERE " +
		"jsonb_typeof(" + alias + ".value) = jsonb_typeof(" + value + ") AND " + alias + ".value " + op + " " + value + ")"
}

func and(parts ...string) string {
	if len(parts) == 0 {
		return "TRUE"
	}
	return "(" + strings.Join(parts, " AND ") + ")"
}

func or(parts ...string) string {
	if len(parts) == 0 {
		return "FALSE"
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func modelFields(value interface{}) map[string]interface{} {
	raw, err := json.Marshal(value)
	if err != nil {
		logger.DiscLog.Warnln("Marshal query model: ", err)
		return nil
	}
	var fields map[string]interface{}
	if err = json.Unmarshal(raw, &fields); err != nil {
		logger.DiscLog.Warnln("Unmarshal query model: ", err)
	}
	return fields
}
