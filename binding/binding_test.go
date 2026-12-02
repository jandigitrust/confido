package binding_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jandigitrust/confido/binding"
	"github.com/jandigitrust/confido/contracts"
)

type vector struct {
	Configuration json.RawMessage `json:"configuration"`
	Prepare       struct {
		Origin    string         `json:"origin"`
		Challenge binding.Octets `json:"challenge"`
	} `json:"prepare"`
	Context  binding.Octets     `json:"exporter_context"`
	Request  binding.Octets     `json:"request_body"`
	State    binding.Octets     `json:"state"`
	TLS      binding.TLSContext `json:"tls"`
	Response binding.Octets     `json:"response"`
}

func legacy(t *testing.T) (*binding.Verifier, vector) {
	t.Helper()
	raw, err := os.ReadFile("testdata/legacy-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vector
	if json.Unmarshal(raw, &f) != nil {
		t.Fatal("vector decode")
	}
	v, err := binding.NewJSON(f.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	return v, f
}
func wantError(t *testing.T, err error, want binding.Error) {
	t.Helper()
	if err != want {
		t.Fatalf("got %v, want %v", err, want)
	}
}
func signed(t *testing.T, key ed25519.PrivateKey, profile string, challenge, exporter, cert []byte, approved bool) []byte {
	t.Helper()
	// Independent peer construction: do not use library transcript helpers.
	h := sha256.New()
	h.Write([]byte(profile))
	h.Write(challenge)
	h.Write(exporter)
	digest := sha256.Sum256(cert)
	h.Write(digest[:])
	octets := func(b []byte) []int {
		out := make([]int, len(b))
		for i, v := range b {
			out[i] = int(v)
		}
		return out
	}
	commitment := octets(h.Sum(nil))
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if encoder.Encode([]any{profile, commitment, approved}) != nil {
		t.Fatal("signature input")
	}
	sig := ed25519.Sign(key, bytes.TrimSuffix(buffer.Bytes(), []byte{'\n'}))
	raw, err := json.Marshal(map[string]any{"profile": profile, "binding": commitment, "approved": approved, "signature": octets(sig)})
	if err != nil {
		t.Fatal("peer response")
	}
	return raw
}
func TestHistoricalWireVector(t *testing.T) {
	v, f := legacy(t)
	plan, err := v.Prepare(f.Prepare.Origin, f.Prepare.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Exporter.Label != binding.ExporterLabel || plan.Exporter.Length != 32 || !bytes.Equal(plan.Exporter.Context, f.Context) || !bytes.Equal(plan.RequestBody, f.Request) || !bytes.Equal(plan.State, f.State) {
		t.Fatal("historical wire changed")
	}
	result, err := v.Complete(plan.State, f.TLS, f.Response)
	if err != nil || result.Profile != binding.Profile {
		t.Fatal("independent signed vector rejected")
	}
	again, err := v.Complete(plan.State, f.TLS, f.Response)
	if err != nil || again != result {
		t.Fatal("non-deterministic recheck")
	}
	f.TLS.Exporter[0] ^= 1
	_, err = v.Complete(plan.State, f.TLS, f.Response)
	wantError(t, err, binding.BindingMismatch)
}
func TestSignedOutcomesAndLocalContexts(t *testing.T) {
	_, f := legacy(t)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := binding.New(pub)
	good := signed(t, key, binding.Profile, f.Prepare.Challenge, f.TLS.Exporter, f.TLS.PeerCertificateDER, true)
	for _, field := range []string{"challenge", "exporter", "certificate", "profile", "key", "rejection", "signature"} {
		t.Run(field, func(t *testing.T) {
			current := v
			response := good
			state := bytes.Clone(f.State)
			tls := f.TLS
			want := binding.BindingMismatch
			switch field {
			case "challenge":
				plan, _ := v.Prepare(f.Prepare.Origin, bytes.Repeat([]byte{7}, 32))
				state = plan.State
			case "exporter":
				tls.Exporter = bytes.Repeat([]byte{8}, 32)
			case "certificate":
				tls.PeerCertificateDER = []byte("another leaf")
			case "profile":
				response = signed(t, key, "unknown-profile", f.Prepare.Challenge, tls.Exporter, tls.PeerCertificateDER, true)
				want = binding.UnsupportedProfile
			case "key":
				pub, _, _ := ed25519.GenerateKey(rand.Reader)
				current, _ = binding.New(pub)
				want = binding.InvalidSignature
			case "rejection":
				current, _ = binding.New(pub)
				response = signed(t, key, binding.Profile, f.Prepare.Challenge, tls.Exporter, tls.PeerCertificateDER, false)
				want = binding.Rejected
			case "signature":
				response = bytes.Replace(good, []byte(`"approved":true`), []byte(`"approved":false`), 1)
				want = binding.InvalidSignature
			}
			_, err := current.Complete(state, tls, response)
			wantError(t, err, want)
		})
	}
}
func TestExplicitProtocolParametersAndJSONEscaping(t *testing.T) {
	_, f := legacy(t)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	profile, label := `consumer<&>-v7`, `EXPORTER-consumer<&>-v7`
	v, err := binding.NewWithProfile(profile, label, pub)
	if err != nil {
		t.Fatal(err)
	}
	origin := "\\\"\n\x00é\u2028\u2029<&>"
	plan, err := v.Prepare(origin, f.Prepare.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	var context []json.RawMessage
	if json.Unmarshal(plan.Exporter.Context, &context) != nil {
		t.Fatal("context shape")
	}
	if !bytes.Contains(plan.Exporter.Context, []byte("é\u2028\u2029<&>")) || bytes.Contains(plan.Exporter.Context, []byte(`\u2028`)) || !bytes.Contains(plan.RequestBody, []byte(profile)) {
		t.Fatal("serde wire escaping changed")
	}
	var actual string
	json.Unmarshal(context[2], &actual)
	if actual != origin || plan.Exporter.Label != label {
		t.Fatal("origin/label changed")
	}
	response := signed(t, key, profile, f.Prepare.Challenge, f.TLS.Exporter, f.TLS.PeerCertificateDER, true)
	if _, err = v.Complete(plan.State, f.TLS, response); err != nil {
		t.Fatal(err)
	}
	defaults, _ := binding.New(pub)
	_, err = defaults.Complete(plan.State, f.TLS, response)
	wantError(t, err, binding.UnsupportedProfile)
	for _, pair := range [][2]string{{"", label}, {strings.Repeat("p", 129), label}, {"p", "EXPORTER-"}, {"p", strings.Repeat("x", 250)}, {"p", "not-exporter"}, {"é", label}, {"p", "EXPORTER-new\nline"}} {
		_, err = binding.NewWithProfile(pair[0], pair[1], pub)
		wantError(t, err, binding.InvalidProfile)
	}
	if _, err = binding.NewWithProfile(strings.Repeat("p", 128), "EXPORTER-"+strings.Repeat("x", 240), pub); err != nil {
		t.Fatal("exact profile bounds")
	}
}
func TestMalformedMissingAndUnsupportedInputs(t *testing.T) {
	v, f := legacy(t)
	for _, raw := range [][]byte{[]byte(`null`), []byte(`{}`), []byte(` `), []byte(`{invalid`), bytes.Replace(f.Response, []byte(`"profile"`), []byte(`"Profile"`), 1), append([]byte(`{"approved":true,`), f.Response[1:]...)} {
		_, err := v.Complete(f.State, f.TLS, raw)
		wantError(t, err, binding.MalformedEvidence)
	}
	_, err := v.Complete(f.State, f.TLS, nil)
	wantError(t, err, binding.MissingEvidence)
	for _, state := range [][]byte{nil, []byte(`null`), []byte(`{"challenge":[1]}`), []byte(`{"challenge":null}`), append([]byte(`{"challenge":[],`), f.State[1:]...)} {
		_, err = v.Complete(state, f.TLS, f.Response)
		wantError(t, err, binding.InvalidContext)
	}
	tls := f.TLS
	tls.NegotiatedVersion = 0x0303
	_, err = v.Complete(f.State, tls, f.Response)
	wantError(t, err, binding.UnsupportedTLSVersion)
	for _, exporter := range [][]byte{nil, make([]byte, 31), make([]byte, 33)} {
		tls = f.TLS
		tls.Exporter = exporter
		_, err = v.Complete(f.State, tls, f.Response)
		wantError(t, err, binding.InvalidContext)
	}
	for _, raw := range []string{`{}`, `null`, `{"schema_version":1,"verification_key":null}`, `{"schema_version":1,"verification_key":[256]}`, `{"schema_version":1,"schema_version":1}`, `{"schema_version":2}`, `{"schema_version":1,"verification_key":"secret"}`} {
		if _, err = binding.NewJSON([]byte(raw)); err == nil {
			t.Fatal("malformed configuration accepted")
		}
	}
}
func TestResourceBoundariesAndConcurrentIsolation(t *testing.T) {
	v, f := legacy(t)
	response := append(bytes.Clone(f.Response), bytes.Repeat([]byte{' '}, binding.MaxInput-len(f.Response))...)
	if _, err := v.Complete(f.State, f.TLS, response); err != nil {
		t.Fatal("exact response limit")
	}
	_, err := v.Complete(f.State, f.TLS, append(response, ' '))
	wantError(t, err, binding.ResourceLimit)
	state := append(bytes.Clone(f.State), bytes.Repeat([]byte{' '}, binding.MaxInput-len(f.State))...)
	if _, err = v.Complete(state, f.TLS, f.Response); err != nil {
		t.Fatal("exact state limit")
	}
	_, err = v.Complete(append(state, ' '), f.TLS, f.Response)
	wantError(t, err, binding.ResourceLimit)
	_, err = v.Prepare(strings.Repeat("x", binding.MaxOrigin+1), f.Prepare.Challenge)
	wantError(t, err, binding.ResourceLimit)
	if _, err = v.Prepare(strings.Repeat("x", binding.MaxOrigin), f.Prepare.Challenge); err != nil {
		t.Fatal("exact origin limit")
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := binding.New(pub)
	cert := bytes.Repeat([]byte{9}, binding.MaxInput)
	signed := signed(t, key, binding.Profile, f.Prepare.Challenge, f.TLS.Exporter, cert, true)
	tls := f.TLS
	tls.PeerCertificateDER = cert
	if _, err = other.Complete(f.State, tls, signed); err != nil {
		t.Fatal("exact certificate limit")
	}
	tls.PeerCertificateDER = append(cert, 9)
	_, err = other.Complete(f.State, tls, signed)
	wantError(t, err, binding.ResourceLimit)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 4 {
				if _, err := v.Complete(f.State, f.TLS, f.Response); err != nil {
					t.Error(err)
				}
				if _, err := other.Complete(f.State, f.TLS, f.Response); err != binding.InvalidSignature {
					t.Error("cross-key substitution")
				}
			}
		})
	}
	wg.Wait()
}
func TestCapabilitiesAndSafeErrors(t *testing.T) {
	var metadata struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(contracts.BindingCapabilities(), &metadata) != nil || len(metadata.Errors) != 14 {
		t.Fatal("capability shape")
	}
	for i, kind := range metadata.Errors {
		if binding.Error(i+1).Error() != "binding: "+kind {
			t.Fatal("ABI error ordering")
		}
	}
	marker := "PRIVATE-INPUT-MARKER"
	v, f := legacy(t)
	_, err := v.Complete(f.State, f.TLS, []byte(marker))
	if strings.Contains(fmt.Sprintf("%v %+v", err, err), marker) {
		t.Fatal("unsafe diagnostics")
	}
}

func TestOctetsRejectLossyRepresentations(t *testing.T) {
	for _, raw := range []string{`null`, `"AA=="`, `[null]`, `[-1]`, `[256]`, `[1.5]`, `[1e0]`} {
		var data binding.Octets
		if json.Unmarshal([]byte(raw), &data) == nil {
			t.Fatal("lossy byte representation accepted")
		}
	}
	var data binding.Octets
	if json.Unmarshal([]byte(`[0,255]`), &data) != nil || !bytes.Equal(data, []byte{0, 255}) {
		t.Fatal("valid byte bounds")
	}
}
func TestApprovedKeyIsCopiedAndDiagnosticsRedactContext(t *testing.T) {
	_, f := legacy(t)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := binding.New(pub)
	pub[0] ^= 1
	response := signed(t, key, binding.Profile, f.Prepare.Challenge, f.TLS.Exporter, f.TLS.PeerCertificateDER, true)
	verified, err := v.Complete(f.State, f.TLS, response)
	if err != nil {
		t.Fatal("caller key buffer changed verifier")
	}
	marker := "PRIVATE-CONTEXT-MARKER"
	plan, _ := v.Prepare(marker, f.Prepare.Challenge)
	tls := f.TLS
	tls.PeerCertificateDER = []byte(marker)
	for _, value := range []any{v, plan, tls, verified} {
		if strings.Contains(fmt.Sprintf("%v %#v %+v", value, value, value), marker) {
			t.Fatal("unsafe default formatting")
		}
	}
}
