// Package binding verifies signed statements bound to caller-observed TLS
// sessions. It owns the protocol, not TLS I/O, TEE appraisal or traffic admission.
// The wire contract and historical source attribution are in docs/protocols/session-binding.md.
package binding

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jandigitrust/confido/contracts"
)

const (
	Profile          = "confido-binding-fixture-v1"
	ExporterLabel    = "EXPORTER-confido-binding-fixture-v1"
	TLS13            = 0x0304
	MaxInput         = 65536
	MaxOrigin        = 4096
	MaxConfiguration = 4096
	// Three maximum-size octet arrays expand to less than this JSON envelope.
	MaxEnvelope = 1 << 20
)

// Error is a binding ABI v1 status, independent of appraisal ABI status numbers.
// It never contains caller-supplied strings, bytes or nested parser diagnostics.
type Error uint32

const (
	InvalidConfiguration Error = iota + 1
	InvalidProfile
	UnsupportedProfile
	UnsupportedTLSVersion
	InvalidContext
	MissingEvidence
	MalformedEvidence
	InvalidSignature
	BindingMismatch
	Rejected
	ResourceLimit
	Closed
	Internal
	Capacity
)

func (e Error) Error() string {
	names := [...]string{"invalid_configuration", "invalid_profile", "unsupported_profile", "unsupported_tls_version", "invalid_context", "missing_evidence", "malformed_evidence", "invalid_signature", "binding_mismatch", "rejected", "resource_limit", "closed", "internal", "capacity"}
	if e < 1 || int(e) > len(names) {
		return "binding: internal"
	}
	return "binding: " + names[e-1]
}

// Octets encodes bytes as JSON integer arrays, preserving the historical wire
// format. Strings, null, non-integers and values outside 0..255 are rejected.
type Octets []byte

func (b Octets) MarshalJSON() ([]byte, error) {
	out := []byte{'['}
	for i, v := range b {
		if i != 0 {
			out = append(out, ',')
		}
		out = strconv.AppendUint(out, uint64(v), 10)
	}
	return append(out, ']'), nil
}
func (b *Octets) UnmarshalJSON(raw []byte) error {
	var values []*uint16
	if json.Unmarshal(raw, &values) != nil || values == nil {
		return InvalidContext
	}
	out := make(Octets, len(values))
	for i, v := range values {
		if v == nil || *v > 255 {
			return InvalidContext
		}
		out[i] = byte(*v)
	}
	*b = out
	return nil
}

// Verifier is immutable and safe for concurrent use after construction. It has
// no clock, replay cache, attempt consumption, transport or evidence appraiser.
type Verifier struct {
	profile, label string
	key            ed25519.PublicKey
}

// New configures the historical default protocol with an independently approved key.
func New(key []byte) (*Verifier, error) { return NewWithProfile(Profile, ExporterLabel, key) }

// NewWithProfile explicitly selects the same signed-statement wire layout under
// caller-approved domain parameters. It never negotiates with peer evidence.
func NewWithProfile(profile, label string, key []byte) (*Verifier, error) {
	graphic := func(s string) bool {
		for _, b := range []byte(s) {
			if b < 0x21 || b > 0x7e {
				return false
			}
		}
		return true
	}
	if len(profile) == 0 || len(profile) > 128 || !graphic(profile) || len(label) <= len("EXPORTER-") || len(label) > 249 || !strings.HasPrefix(label, "EXPORTER-") || !graphic(label) {
		return nil, InvalidProfile
	}
	if len(key) != ed25519.PublicKeySize {
		return nil, InvalidConfiguration
	}
	return &Verifier{profile, label, bytes.Clone(key)}, nil
}

// NewJSON decodes binding configuration v1. No report, CoRIM or private key is
// needed. Both optional protocol parameters must be present together or omitted.
func NewJSON(raw []byte) (*Verifier, error) {
	if len(raw) > MaxConfiguration {
		return nil, ResourceLimit
	}
	var cfg struct {
		Version *uint32         `json:"schema_version"`
		Key     Octets          `json:"verification_key"`
		Profile json.RawMessage `json:"profile"`
		Label   json.RawMessage `json:"exporter_label"`
	}
	if contracts.Decode(raw, &cfg) != nil || cfg.Version == nil || *cfg.Version != 1 {
		return nil, InvalidConfiguration
	}
	if cfg.Profile == nil && cfg.Label == nil {
		return New(cfg.Key)
	}
	var profile, label string
	if cfg.Profile == nil || cfg.Label == nil || json.Unmarshal(cfg.Profile, &profile) != nil || json.Unmarshal(cfg.Label, &label) != nil {
		return nil, InvalidProfile
	}
	return NewWithProfile(profile, label, cfg.Key)
}

// ExporterRequest gives exact ordinary TLS 1.3 exporter inputs after Finished.
type ExporterRequest struct {
	Label   string `json:"label"`
	Context Octets `json:"context"`
	Length  uint32 `json:"length"`
}

// Prepared contains peer request bytes and opaque state retained only by the
// connection owner. The owner generates the challenge and consumes one attempt.
type Prepared struct {
	Exporter    ExporterRequest `json:"exporter"`
	RequestBody Octets          `json:"request_body"`
	State       Octets          `json:"state"`
}

// TLSContext must come from the same authenticated connection, never the peer's JSON.
type TLSContext struct {
	NegotiatedVersion  uint16 `json:"negotiated_version"`
	Exporter           Octets `json:"exporter"`
	PeerCertificateDER Octets `json:"peer_certificate_der"`
}

// Verified means the signed statement matched the supplied local TLS context
// and its signed outcome was approval. It asserts neither TEE provenance nor
// application authorization; callers must enforce their own deadline and lifetime.
type Verified struct {
	Profile string `json:"profile"`
}

// jsonString preserves serde_json's historical string/array representation. In
// particular HTML and U+2028/U+2029 escaping must not change exporter context bytes.
func jsonString(s string) []byte {
	out := []byte{'"'}
	const hex = "0123456789abcdef"
	for _, r := range s {
		switch r {
		case '"', '\\':
			out = append(out, '\\', byte(r))
		case '\b':
			out = append(out, '\\', 'b')
		case '\f':
			out = append(out, '\\', 'f')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			if r < 0x20 {
				out = append(out, '\\', 'u', '0', '0', hex[r>>4], hex[r&15])
			} else {
				out = utf8.AppendRune(out, r)
			}
		}
	}
	return append(out, '"')
}
func compact(value any) []byte {
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	// Only fixed records, bools and Octets enter this helper; encoding cannot fail.
	if err := e.Encode(value); err != nil {
		panic(err)
	}
	return bytes.TrimSuffix(out.Bytes(), []byte{'\n'})
}

// Prepare fixes the exact origin and fresh caller challenge into exporter
// parameters. It performs no random generation, TLS operation or network I/O.
func (v *Verifier) Prepare(origin string, challenge []byte) (Prepared, error) {
	if v == nil || len(v.key) != ed25519.PublicKeySize {
		return Prepared{}, InvalidConfiguration
	}
	if len(origin) > MaxOrigin {
		return Prepared{}, ResourceLimit
	}
	if origin == "" || !utf8.ValidString(origin) || len(challenge) != 32 {
		return Prepared{}, InvalidContext
	}
	challenge = bytes.Clone(challenge)
	context := append([]byte{'['}, jsonString(v.profile)...)
	context = append(context, `,"server",`...)
	context = append(context, jsonString(origin)...)
	context = append(context, ',')
	context = append(context, compact(Octets(challenge))...)
	context = append(context, ']')
	state := compact(struct {
		Challenge Octets `json:"challenge"`
	}{challenge})
	body := compact(struct {
		Challenge Octets `json:"challenge"`
		Profile   string `json:"profile"`
	}{challenge, v.profile})
	return Prepared{ExporterRequest{v.label, context, 32}, body, state}, nil
}

// Complete authenticates original response bytes against caller-retained state
// and local TLS observations. Rechecking identical inputs is deterministic and
// does not renew or consume an attempt. A signed rejection remains a rejection.
func (v *Verifier) Complete(state []byte, tls TLSContext, response []byte) (Verified, error) {
	if v == nil || len(v.key) != ed25519.PublicKeySize {
		return Verified{}, InvalidConfiguration
	}
	if tls.NegotiatedVersion != TLS13 {
		return Verified{}, UnsupportedTLSVersion
	}
	if len(state) > MaxInput || len(tls.PeerCertificateDER) > MaxInput || len(response) > MaxInput {
		return Verified{}, ResourceLimit
	}
	if len(tls.Exporter) != 32 || len(tls.PeerCertificateDER) == 0 {
		return Verified{}, InvalidContext
	}
	var local struct {
		Challenge Octets `json:"challenge"`
	}
	if contracts.Decode(state, &local) != nil || len(local.Challenge) != 32 {
		return Verified{}, InvalidContext
	}
	if len(response) == 0 {
		return Verified{}, MissingEvidence
	}
	var evidence struct {
		Profile   *string `json:"profile"`
		Binding   Octets  `json:"binding"`
		Approved  *bool   `json:"approved"`
		Signature *Octets `json:"signature"`
	}
	if contracts.Decode(response, &evidence) != nil || evidence.Profile == nil || len(evidence.Binding) != 32 || evidence.Approved == nil || evidence.Signature == nil {
		return Verified{}, MalformedEvidence
	}
	if *evidence.Profile != v.profile {
		return Verified{}, UnsupportedProfile
	}
	signed := compact([]any{v.profile, evidence.Binding, *evidence.Approved})
	if !ed25519.Verify(v.key, signed, *evidence.Signature) {
		return Verified{}, InvalidSignature
	}
	cert := sha256.Sum256(tls.PeerCertificateDER)
	h := sha256.New()
	h.Write([]byte(v.profile))
	h.Write(local.Challenge)
	h.Write(tls.Exporter)
	h.Write(cert[:])
	if subtle.ConstantTimeCompare(evidence.Binding, h.Sum(nil)) != 1 {
		return Verified{}, BindingMismatch
	}
	if !*evidence.Approved {
		return Verified{}, Rejected
	}
	return Verified{v.profile}, nil
}

// String and GoString keep ordinary Go diagnostics free of caller material.
func (*Verifier) String() string      { return "binding.Verifier{immutable}" }
func (v *Verifier) GoString() string  { return v.String() }
func (Prepared) String() string       { return "binding.Prepared{opaque attempt}" }
func (p Prepared) GoString() string   { return p.String() }
func (TLSContext) String() string     { return "binding.TLSContext{local observations}" }
func (t TLSContext) GoString() string { return t.String() }
func (Verified) String() string       { return "binding.Verified{approved local binding}" }
func (v Verified) GoString() string   { return v.String() }
