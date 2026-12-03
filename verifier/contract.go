// Package verifier owns the immutable native appraisal engine.
package verifier

import (
	"encoding/json"
	"github.com/jandigitrust/confido/contracts"
	fixedpolicy "github.com/jandigitrust/confido/internal/policy"
	"github.com/jandigitrust/confido/internal/profiles/azurehcl"
)

const MaxBundle = contracts.MaxBundle
const Context = "snp-platform-challenge/1"
const ModelID = "snp-baseline/1"

type Failure = contracts.Failure

func fail(kind string) error { return contracts.Fail(kind) }
func internal() error        { return fail("internal") }

// Configuration is an operator-approved admission, never a peer evidence field.
type Configuration struct {
	RequiredProviders []string `json:"required_providers,omitempty"`
	SchemaVersion     int      `json:"schema_version"`
	CoRIM             []byte   `json:"corim"`
	Model             Model    `json:"model"`
}
type Model struct {
	ID              string  `json:"id"`
	MinimumGuestSVN *uint32 `json:"minimum_guest_svn"`
}

// PlatformConfiguration is schema-5 admission. Separate Go types preserve the
// field counts and positional literals of the existing Configuration and Model.
type PlatformConfiguration struct {
	RequiredProviders []string                   `json:"required_providers,omitempty"`
	SchemaVersion     int                        `json:"schema_version"`
	CoRIM             []byte                     `json:"corim"`
	Model             PlatformModelConfiguration `json:"model"`
}

// PlatformModelConfiguration supplies the required platform parameters for /4.
type PlatformModelConfiguration struct {
	ID              string          `json:"id"`
	MinimumGuestSVN *uint32         `json:"minimum_guest_svn"`
	Platform        *PlatformPolicy `json:"platform,omitempty"`
}

// PlatformPolicy and TCB describe explicit /4 admission requirements. They are
// local operator authority, never taken from an attester or an EAR as defaults.
type PlatformPolicy = fixedpolicy.Platform
type TCB = fixedpolicy.TCB
type MitigationSet = fixedpolicy.MitigationSet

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

const SnapshotContext = azurehcl.SnapshotContext
const SnapshotModel = azurehcl.SnapshotModel
const SnapshotProfile = azurehcl.SnapshotProfile
const MeasuredContext = azurehcl.MeasuredContext
const MeasuredModel = azurehcl.MeasuredModel
const MeasuredProfile = azurehcl.MeasuredProfile
const StrictContext = azurehcl.StrictContext
const StrictModel = azurehcl.StrictModel
const StrictProfile = azurehcl.StrictProfile
const PlatformContext = azurehcl.PlatformContext
const PlatformModel = azurehcl.PlatformModel
const PlatformProfile = azurehcl.PlatformProfile
