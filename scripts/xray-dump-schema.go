//go:build ignore

// Run from the pinned Xray-core checkout. The dump uses Go configuration
// structs, not the protobuf types. Xray-core is MPL-2.0.
package main

import (
	"encoding/json"
	"github.com/xtls/xray-core/infra/conf"
	"os"
	"os/exec"
	"reflect"
	"strings"
)

var schema = map[string]map[string]string{}

func describe(t reflect.Type) string {
	if t.Name() == "Duration" {
		return "Duration"
	}
	if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 {
		return "RawMessage"
	}
	switch t.String() {
	case "json.RawMessage", "conf.Int32Range", "conf.Address", "conf.PortList", "conf.Duration", "conf.StringList", "conf.NetworkList":
		return t.Name()
	}
	switch t.Kind() {
	case reflect.Pointer:
		return "*" + describe(t.Elem())
	case reflect.Slice:
		return "[]" + describe(t.Elem())
	case reflect.Map:
		return "map:" + describe(t.Elem())
	case reflect.Struct:
		name := t.Name()
		if name == "" {
			panic(t.String())
		}
		if _, seen := schema[name]; !seen {
			fields := map[string]string{}
			schema[name] = fields
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				if !f.IsExported() {
					continue
				}
				key, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
				if key == "" {
					key = f.Name
				}
				typ := describe(f.Type)
				if strings.Contains(opts, "omitempty") {
					typ = "?" + typ
				}
				fields[key] = typ
			}
		}
		return name
	default:
		return t.Kind().String()
	}
}

func main() {
	head, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil || strings.TrimSpace(string(head)) != "cb0b20ee851d7fd68a903756b0c6ae3cd6486349" {
		panic("run inside Xray-core v26.12.22")
	}
	describe(reflect.TypeOf(conf.Config{}))
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(schema); err != nil {
		panic(err)
	}
}
