package contracts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
)

const MaxBundle = 16 * 1024 * 1024

type Failure struct {
	Kind string `json:"kind"`
}

func (f *Failure) Error() string { return "Native appraisal failure: " + f.Kind }
func Fail(kind string) error     { return &Failure{Kind: kind} }

func Digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func Decode(raw []byte, out any) error {
	if len(raw) > MaxBundle {
		return Fail("resource_limit")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return Fail("invalid_input")
	}
	return nil
}
