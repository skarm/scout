package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

var sizeSyntax = regexp.MustCompile(SizePattern)

func parseDocument(data []byte) (*jsonconfig.Node, error) {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return jsonconfig.Parse(context.Background(), string(data))
	}

	return jsonconfig.ParseCordisYAML(context.Background(), string(data))
}

// Walk the same exact, case-sensitive field names used by the schema.
func documentValue(n *jsonconfig.Node, t reflect.Type) (any, error) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	switch n.Kind {
	case jsonconfig.KindObject:
		obj := object{}

		for _, m := range n.Members {
			field := fieldType(t, m.Key)
			if field == nil {
				return nil, errors.New("unknown configuration field")
			}

			value, err := documentValue(m.Value, field)
			if err != nil {
				return nil, err
			}

			obj[m.Key] = value
		}

		if rules := fieldRules(t); len(rules) > 0 {
			values := map[string]string{}
			for k, v := range obj {
				values[k], _ = v.(string)
			}

			if err := rules.Validate(values, ""); err != nil {
				return nil, err
			}
		}

		return obj, nil
	case jsonconfig.KindString:
		if t.Kind() == reflect.Int64 {
			v, err := SizeNumber(n.String)
			return json.Number(v), err
		}

		return n.String, nil
	case jsonconfig.KindBool:
		return n.Bool, nil
	case jsonconfig.KindNumber:
		return json.Number(strings.ReplaceAll(n.String, "_", "")), nil
	default:
		return nil, errors.New("invalid configuration value")
	}
}

func fieldType(t reflect.Type, key string) reflect.Type {
	switch t.Kind() {
	case reflect.Map:
		return t.Elem()
	case reflect.Struct:
		for field := range t.Fields() {
			if field.Tag.Get("json") == key {
				return field.Type
			}
		}
	}

	return nil
}

func SizeNumber(raw string) (string, error) {
	if !sizeSyntax.MatchString(raw) {
		return "", errors.New("invalid byte size")
	}

	raw = strings.ReplaceAll(raw, "_", "")
	for _, unit := range []struct {
		name  string
		scale int64
	}{
		{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"KB", 1000}, {"MB", 1000000}, {"GB", 1000000000}, {"B", 1},
	} {
		if !strings.HasSuffix(raw, unit.name) {
			continue
		}

		digits := strings.TrimSuffix(raw, unit.name)

		n, err := strconv.ParseInt(digits, 10, 64)
		if err != nil || n < 0 || n > math.MaxInt64/unit.scale {
			return "", errors.New("invalid or overflowing byte size")
		}

		return strconv.FormatInt(n*unit.scale, 10), nil
	}

	n, err := strconv.ParseInt(raw, 10, 64)

	return strconv.FormatInt(n, 10), err
}
