// Package veraison implements native SNP appraisal with upstream VTS and EAR.
package veraison

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
)

const MaxBundle = 16 * 1024 * 1024
const Context = "snp-platform-challenge/1"
const ModelID = "snp-baseline/1"

type Failure struct {
	Kind string `json:"kind"`
}

func (f *Failure) Error() string { return "Native appraisal failure: " + f.Kind }
func fail(kind string) error     { return &Failure{Kind: kind} }
func internal() error            { return fail("internal") }
func digest(b []byte) string     { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Configuration is an operator-approved admission, never a peer evidence field.
type Configuration struct {
	SchemaVersion int    `json:"schema_version"`
	CoRIM         []byte `json:"corim"`
	Model         Model  `json:"model"`
}
type Model struct {
	ID              string  `json:"id"`
	MinimumGuestSVN *uint32 `json:"minimum_guest_svn"`
}

// Request selects standalone v3 or snapshot v4, without legacy policy/material
// bytes or a caller-supplied replay clock.
type Request struct {
	SchemaVersion  int             `json:"schema_version"`
	Context        string          `json:"context"`
	Nonce          []byte          `json:"nonce"`
	Evidence       json.RawMessage `json:"evidence"`
	MaterialSHA256 string          `json:"material_sha256"`
	ModelSHA256    string          `json:"model_sha256"`
}

func decode(raw []byte, out any) error {
	if len(raw) > MaxBundle {
		return fail("resource_limit")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return fail("invalid_input")
	}
	return nil
}
