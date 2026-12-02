package contracts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"sync"
	"unicode/utf8"
)

const MaxBundle = 16 * 1024 * 1024

type Failure struct {
	Kind string `json:"kind"`
}

func (f *Failure) Error() string { return "Native appraisal failure: " + f.Kind }
func Fail(kind string) error     { return &Failure{Kind: kind} }

func Digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// encoding/json accepts duplicated and case-insensitive member names. Check
// exact names for typed records and unique members throughout opaque evidence.
var shapes sync.Map

func fields(t reflect.Type) map[string]reflect.Type {
	if cached, ok := shapes.Load(t); ok {
		return cached.(map[string]reflect.Type)
	}
	out := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := strings.Split(f.Tag.Get("json"), ",")[0]
		if tag != "" && tag != "-" {
			out[tag] = f.Type
		}
	}
	shapes.Store(t, out)
	return out
}
func members(d *json.Decoder, t reflect.Type, depth int) bool {
	if depth > 128 {
		return false
	}
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	token, err := d.Token()
	if err != nil {
		return false
	}
	if token == nil && t != nil && t.Kind() == reflect.Struct {
		return false
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		var shape map[string]reflect.Type
		if t != nil && t.Kind() == reflect.Struct {
			shape = fields(t)
		}
		for d.More() {
			k, err := d.Token()
			name, ok := k.(string)
			if err != nil || !ok || seen[name] {
				return false
			}
			seen[name] = true
			var child reflect.Type
			if shape != nil {
				child = shape[name]
				if child == nil {
					return false
				}
			}
			if !members(d, child, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim('}')
	case json.Delim('['):
		var child reflect.Type
		if t != nil && t.Kind() == reflect.Slice {
			child = t.Elem()
		}
		for d.More() {
			if !members(d, child, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim(']')
	}
	return token != json.Delim(']') && token != json.Delim('}')
}

func Decode(raw []byte, out any) error {
	if len(raw) > MaxBundle {
		return Fail("resource_limit")
	}
	if !utf8.Valid(raw) {
		return Fail("invalid_input")
	}
	check := json.NewDecoder(bytes.NewReader(raw))
	check.UseNumber()
	if !members(check, reflect.TypeOf(out), 0) {
		return Fail("invalid_input")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return Fail("invalid_input")
	}
	return nil
}
