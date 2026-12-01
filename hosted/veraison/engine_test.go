package veraison

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"sync"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/corim/comid"
	"github.com/veraison/ear"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/proto"
	"github.com/veraison/services/vts/appraisal"
	"github.com/veraison/services/vts/earsigner"
	"github.com/veraison/services/vts/trustedservices"
)

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("key generation failed")
	}
	key, err := jwk.Import(private)
	if err != nil {
		t.Fatal("JWK conversion failed")
	}
	raw, err := json.Marshal(key)
	if err != nil {
		t.Fatal("JWK serialization failed")
	}
	signer := &earsigner.JWT{}
	if err := signer.Init(earsigner.Cfg{Alg: "EdDSA"}, raw); err != nil {
		t.Fatal("signer initialization failed")
	}
	e, err := New(signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}
func fixture(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../verifier/tests/fixtures/sdk-synthetic-request.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func mutation(t *testing.T, edit func(map[string]any)) []byte {
	t.Helper()
	var input map[string]any
	if err := json.Unmarshal(fixture(t), &input); err != nil {
		t.Fatal("fixture decoding failed")
	}
	edit(input)
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal("mutation encoding failed")
	}
	return raw
}
func inner(t *testing.T, target map[string]any, key string, edit func(map[string]any)) {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(target[key].(string))
	if err != nil {
		t.Fatal("fixture field decoding failed")
	}
	var value map[string]any
	if json.Unmarshal(raw, &value) != nil {
		t.Fatal("inner JSON failed")
	}
	edit(value)
	raw, err = json.Marshal(value)
	if err != nil {
		t.Fatal("inner encoding failed")
	}
	target[key] = base64.StdEncoding.EncodeToString(raw)
}
func kind(err error) string {
	if err == nil {
		return ""
	}
	var failure *Failure
	if errors.As(err, &failure) {
		return failure.Kind
	}
	return "unclassified"
}

// This oracle is a separately built core at the issue's pinned baseline, not
// a mock or a second route through the current engine. Compare complete bytes.
func TestBaselineParity(t *testing.T) {
	path := os.Getenv("CONFIDO_BASELINE_BRIDGE")
	if path == "" {
		t.Fatal("run check.py to build the pinned baseline oracle")
	}
	oracle, err := newOracle(path)
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEngine(t)
	type testCase struct {
		name  string
		input []byte
	}
	cases := []testCase{{"signed-positive", fixture(t)}, {"malformed-envelope", []byte("PRIVATE_BAD_INPUT")}, {"empty-object", []byte("{}")}}
	add := func(name string, edit func(map[string]any)) { cases = append(cases, testCase{name, mutation(t, edit)}) }
	add("corrupt-quote", func(v map[string]any) {
		inner(t, v["inputs"].(map[string]any), "report", func(r map[string]any) {
			sig := r["evidence"].(map[string]any)["quote"].(map[string]any)["signature"].([]any)
			sig[0] = float64(int(sig[0].(float64)) ^ 1)
		})
	})
	add("corrupt-hcl-report", func(v map[string]any) {
		inner(t, v["inputs"].(map[string]any), "report", func(r map[string]any) {
			report := r["evidence"].(map[string]any)["report"].([]any)
			report[len(report)-1] = float64(int(report[len(report)-1].(float64)) ^ 1)
		})
	})
	add("platform-mismatch", func(v map[string]any) {
		inner(t, v, "policy", func(p map[string]any) {
			p["platform"].(map[string]any)["launch_measurement"] = hex.EncodeToString(make([]byte, 48))
		})
	})
	add("ark-pin-mismatch", func(v map[string]any) {
		inner(t, v, "policy", func(p map[string]any) {
			p["platform"].(map[string]any)["ark_sha256"] = hex.EncodeToString(make([]byte, 32))
		})
	})
	add("teraveri-reference-selection", func(v map[string]any) {
		inner(t, v, "policy", func(p map[string]any) {
			reference := p["reference"].(map[string]any)
			reference["repository"] = "teraveri/reference-value-registry"
			reference["commit"] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			reference["path"] = "approved/platform/reference.json"
		})
	})
	add("reference-mismatch", func(v map[string]any) {
		inner(t, v["inputs"].(map[string]any), "reference", func(r map[string]any) {
			r["ima_measurements"].([]any)[0].(map[string]any)["filedata_hash"] = hex.EncodeToString(make([]byte, 32))
		})
		raw, _ := base64.StdEncoding.DecodeString(v["inputs"].(map[string]any)["reference"].(string))
		hash := sha256.Sum256(raw)
		inner(t, v, "policy", func(p map[string]any) { p["reference"].(map[string]any)["sha256"] = hex.EncodeToString(hash[:]) })
	})
	add("reference-pin-mismatch", func(v map[string]any) {
		inner(t, v, "policy", func(p map[string]any) {
			p["reference"].(map[string]any)["sha256"] = hex.EncodeToString(make([]byte, 32))
		})
	})
	add("nonce-mismatch", func(v map[string]any) {
		v["context"].(map[string]any)["expected_nonce_base64"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
	})
	add("caller-time", func(v map[string]any) { v["context"].(map[string]any)["evaluation_unix_seconds"] = float64(0) })
	add("unsupported-wire", func(v map[string]any) {
		inner(t, v["inputs"].(map[string]any), "report", func(r map[string]any) { r["wireVersion"] = float64(99) })
	})
	add("unsupported-evidence-profile", func(v map[string]any) {
		inner(t, v["inputs"].(map[string]any), "report", func(r map[string]any) { r["profile"] = "other/99" })
	})
	for _, field := range []string{"report", "amd_chain", "vcek", "reference"} {
		add("missing-"+field, func(v map[string]any) { v["inputs"].(map[string]any)[field] = "" })
		add("malformed-"+field, func(v map[string]any) {
			v["inputs"].(map[string]any)[field] = base64.StdEncoding.EncodeToString([]byte("PRIVATE_BAD_MATERIAL"))
		})
	}
	add("malformed-base64", func(v map[string]any) { v["policy"] = "%%%%" })
	add("invalid-policy", func(v map[string]any) { v["policy"] = base64.StdEncoding.EncodeToString([]byte("PRIVATE_BAD_POLICY")) })
	add("unsupported-policy-profile", func(v map[string]any) { inner(t, v, "policy", func(p map[string]any) { p["profile"] = "other/99" }) })
	add("unsupported-policy-version", func(v map[string]any) {
		inner(t, v, "policy", func(p map[string]any) { p["schema_version"] = float64(99) })
	})
	add("unsupported-envelope-version", func(v map[string]any) { v["schema_version"] = float64(99) })
	add("invalid-context", func(v map[string]any) { v["context"] = nil })
	add("invalid-time", func(v map[string]any) { v["context"].(map[string]any)["evaluation_unix_seconds"] = float64(-1) })
	add("unknown-field", func(v map[string]any) { v["extra"] = true })
	add("report-budget", func(v map[string]any) {
		v["inputs"].(map[string]any)["report"] = base64.StdEncoding.EncodeToString(make([]byte, 4*1024*1024+1))
	})
	add("policy-budget", func(v map[string]any) { v["policy"] = base64.StdEncoding.EncodeToString(make([]byte, 64*1024+1)) })
	cases = append(cases, testCase{"duplicate-field", bytes.Replace(fixture(t), []byte(`"schema_version":2`), []byte(`"schema_version":2,"schema_version":2`), 1)}, testCase{"envelope-budget", bytes.Repeat([]byte{' '}, MaxBundle+1)})
	add("exact-whitespace", func(v map[string]any) {
		inputs := v["inputs"].(map[string]any)
		for _, field := range []string{"report", "reference", "amd_chain"} {
			raw, _ := base64.StdEncoding.DecodeString(inputs[field].(string))
			inputs[field] = base64.StdEncoding.EncodeToString(append(raw, '\n', '\t'))
		}
		raw, _ := base64.StdEncoding.DecodeString(inputs["reference"].(string))
		hash := sha256.Sum256(raw)
		inner(t, v, "policy", func(p map[string]any) { p["reference"].(map[string]any)["sha256"] = hex.EncodeToString(hash[:]) })
		raw, _ = base64.StdEncoding.DecodeString(v["policy"].(string))
		v["policy"] = base64.StdEncoding.EncodeToString(append(raw, '\n'))
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, wantErr := oracle.invoke(context.Background(), "verify", tc.input)
			got, gotErr := e.Verify(context.Background(), tc.input)
			if kind(gotErr) != kind(wantErr) {
				t.Fatalf("error category differs: hosted=%s baseline=%s", kind(gotErr), kind(wantErr))
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("result bytes differ: hosted=%x baseline=%x", sha256.Sum256(got), sha256.Sum256(want))
			}
			if gotErr == nil {
				var payload map[string]any
				if json.Unmarshal(got, &payload) != nil {
					t.Fatal("invalid result")
				}
				if (tc.name == "signed-positive" || tc.name == "exact-whitespace" || tc.name == "teraveri-reference-selection") && payload["status"] != "verified" {
					t.Fatal("positive oracle fixture must verify")
				}
			}
		})
	}
	if len(e.store.active) != 0 {
		t.Fatal("completed requests retained material")
	}
}

func TestConcurrentRequestIsolation(t *testing.T) {
	e := newTestEngine(t)
	positive := fixture(t)
	negative := mutation(t, func(v map[string]any) {
		inner(t, v, "policy", func(p map[string]any) {
			p["reference"].(map[string]any)["sha256"] = hex.EncodeToString(make([]byte, 32))
		})
		v["inputs"].(map[string]any)["reference"] = base64.StdEncoding.EncodeToString([]byte("different request reference"))
	})
	inputs := [][]byte{positive, negative}
	expected := make([][]byte, 2)
	for i, input := range inputs {
		var err error
		expected[i], err = oracle(t).invoke(context.Background(), "verify", input)
		if err != nil {
			t.Fatal(err)
		}
	}
	if bytes.Equal(expected[0], expected[1]) {
		t.Fatal("isolation fixtures must differ")
	}
	start := make(chan struct{})
	failures := make(chan bool, 16)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			got, err := e.Verify(context.Background(), inputs[index%2])
			failures <- err != nil || !bytes.Equal(got, expected[index%2])
		}(i)
	}
	close(start)
	wg.Wait()
	close(failures)
	for failed := range failures {
		if failed {
			t.Fatal("concurrent invocation substituted policy/material/result")
		}
	}
	if len(e.store.active) != 0 {
		t.Fatal("concurrent requests retained material")
	}
}

func TestStoreScopeAndSubstitution(t *testing.T) {
	e := newTestEngine(t)
	a, err := e.store.admit(context.Background(), fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	defer e.store.remove(a.id)
	b, err := e.store.admit(context.Background(), append(fixture(t), ' '))
	if err != nil {
		t.Fatal(err)
	}
	defer e.store.remove(b.id)
	if _, err := e.store.GetKeyTriples(a.env, a.id+"/"+schemeName, false); err != nil {
		t.Fatal("normal anchor lookup failed")
	}
	if _, err := e.store.GetValueTriples(a.env, a.id+"/"+schemeName, true); err != nil {
		t.Fatal("normal reference lookup failed")
	}
	if _, err := e.store.GetKeyTriples(a.env, b.id+"/"+schemeName, false); err == nil {
		t.Fatal("cross-request anchor lookup accepted")
	}
	if _, err := e.store.GetValueTriples(a.env, b.id+"/"+schemeName, true); err == nil {
		t.Fatal("cross-request reference lookup accepted")
	}
	if _, err := e.store.GetValueTriples(a.env, a.id+"/"+schemeName, false); err == nil {
		t.Fatal("inexact reference lookup accepted")
	}
	if e.store.AddCorimBytes(nil, "global", true) == nil || e.store.SetEndorsementsState("global", nil, true) == nil {
		t.Fatal("request store permits provisioning")
	}
	s := &confidoScheme{store: e.store}
	evidence := &appraisal.Evidence{TenantID: a.id, Data: a.input, MediaType: mediaType, Nonce: a.env.Instance.Bytes()}
	if s.ValidateEvidenceIntegrity(evidence, []*comid.KeyTriple{b.anchor}, []*comid.ValueTriple{a.reference}) == nil {
		t.Fatal("substituted anchor accepted")
	}
	if s.ValidateEvidenceIntegrity(evidence, []*comid.KeyTriple{a.anchor}, []*comid.ValueTriple{b.reference}) == nil {
		t.Fatal("substituted reference accepted")
	}
	evidence.Data = b.input
	if _, err := s.GetTrustAnchorIDs(evidence); err == nil {
		t.Fatal("substituted snapshot accepted")
	}
	e.store.remove(a.id)
	if _, err := e.store.GetKeyTriples(a.env, a.id+"/"+schemeName, false); err == nil {
		t.Fatal("retired request remains accessible")
	}
}

type faultSigner struct {
	earsigner.IEarSigner
	mode string
}

func (s faultSigner) Sign(result ear.AttestationResult) ([]byte, error) {
	switch s.mode {
	case "failure":
		return nil, errors.New("PRIVATE_SIGNER_FAILURE")
	case "missing-payload":
		result.Submods[schemeName].VeraisonAnnotatedEvidence = nil
	case "wrong-association":
		(*result.Submods[schemeName].VeraisonAnnotatedEvidence)[associationClaim] = "other-request"
	case "wrong-payload":
		(*result.Submods[schemeName].VeraisonAnnotatedEvidence)[payloadClaim] = base64.StdEncoding.EncodeToString([]byte(`{}`))
	}
	signed, err := s.IEarSigner.Sign(result)
	if s.mode == "invalid-signature" && len(signed) > 10 {
		signed[len(signed)-10] ^= 1
	}
	return signed, err
}
func TestEARFinalizationAndSigningFailures(t *testing.T) {
	for _, mode := range []string{"failure", "missing-payload", "wrong-association", "wrong-payload", "invalid-signature"} {
		t.Run(mode, func(t *testing.T) {
			e := newTestEngine(t)
			e.vts.EarSigner = faultSigner{IEarSigner: e.signer, mode: mode}
			payload, err := e.Verify(context.Background(), fixture(t))
			if kind(err) != "internal" || payload != nil {
				t.Fatal("EAR/signing failure returned an appraisal")
			}
		})
	}
}

type badEvidenceScheme struct{ handler.ISchemeHandler }

func (s badEvidenceScheme) ValidateEvidenceIntegrity(*appraisal.Evidence, []*comid.KeyTriple, []*comid.ValueTriple) error {
	return handler.BadEvidence("fixture bad evidence")
}
func TestHandledVTSBadEvidenceHasNoConfidoResult(t *testing.T) {
	e := newTestEngine(t)
	value, err := e.vts.SchemePluginManager.LookupByMediaType(mediaType)
	if err != nil {
		t.Fatal(err)
	}
	e.vts.SchemePluginManager = registry[handler.ISchemeHandler]{value: badEvidenceScheme{ISchemeHandler: value}}
	payload, err := e.Verify(context.Background(), fixture(t))
	if kind(err) != "internal" || payload != nil {
		t.Fatal("handled VTS failure was mistaken for a completed Confido appraisal")
	}
}

func TestPreparedConfigurationEarlyValidation(t *testing.T) {
	e := newTestEngine(t)
	config, err := os.ReadFile("../../verifier/tests/fixtures/sdk-prepared-configuration.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ValidateConfiguration(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	if err := e.ValidateConfiguration(context.Background(), []byte("{}")); kind(err) != "invalid_input" {
		t.Fatal("configuration error category changed")
	}
	if len(e.store.active) != 0 {
		t.Fatal("configuration validation admitted material")
	}
}

// Compile-time assertion keeps tests on the real upstream server contract.
var _ proto.VTSServer = (*trustedservices.GRPC)(nil)

func TestCancelledRequestDoesNotAdmit(t *testing.T) {
	e := newTestEngine(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.Verify(ctx, fixture(t)); kind(err) != "internal" {
		t.Fatal("cancelled request returned an appraisal")
	}
	if len(e.store.active) != 0 {
		t.Fatal("cancelled request retained material")
	}
}

type lookupFailureScheme struct {
	handler.ISchemeHandler
	anchor bool
}

func (s lookupFailureScheme) GetTrustAnchorIDs(e *appraisal.Evidence) ([]*comid.Environment, error) {
	if !s.anchor {
		return s.ISchemeHandler.GetTrustAnchorIDs(e)
	}
	return []*comid.Environment{{Instance: comid.MustNewBytesInstance(bytes.Repeat([]byte{0x42}, 32))}}, nil
}
func (s lookupFailureScheme) GetReferenceValueIDs(anchors []*comid.KeyTriple, claims map[string]any) ([]*comid.Environment, error) {
	if s.anchor {
		return s.ISchemeHandler.GetReferenceValueIDs(anchors, claims)
	}
	return []*comid.Environment{{Instance: comid.MustNewBytesInstance(bytes.Repeat([]byte{0x42}, 32))}}, nil
}
func TestVTSStoreLookupFailures(t *testing.T) {
	for _, anchor := range []bool{true, false} {
		e := newTestEngine(t)
		value, err := e.vts.SchemePluginManager.LookupByMediaType(mediaType)
		if err != nil {
			t.Fatal(err)
		}
		e.vts.SchemePluginManager = registry[handler.ISchemeHandler]{value: lookupFailureScheme{ISchemeHandler: value, anchor: anchor}}
		payload, err := e.Verify(context.Background(), fixture(t))
		if kind(err) != "internal" || payload != nil || len(e.store.active) != 0 {
			t.Fatal("VTS lookup failure became a completed appraisal")
		}
	}
}

func TestNoAmbientOPAPolicy(t *testing.T) {
	t.Setenv("POLICY_BACKEND", "invalid-operator-backend")
	t.Setenv("VTS_POLICY_BACKEND", "invalid-operator-backend")
	e := newTestEngine(t)
	want, err := oracle(t).invoke(context.Background(), "verify", fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.Verify(context.Background(), fixture(t))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("ambient policy configuration changed the appraisal")
	}
	keys, err := e.vts.PolicyManager.Store.GetPolicyKeys()
	if err != nil || len(keys) != 0 {
		t.Fatal("request material became a VTS policy")
	}
}

type observedRegistry struct {
	registry[handler.ISchemeHandler]
	calls int
}

func (r *observedRegistry) LookupByMediaType(mediaType string) (handler.ISchemeHandler, error) {
	r.calls++
	return r.registry.LookupByMediaType(mediaType)
}
func TestInvalidConfigurationFailsBeforeVTS(t *testing.T) {
	e := newTestEngine(t)
	value, err := e.vts.SchemePluginManager.LookupByMediaType(mediaType)
	if err != nil {
		t.Fatal(err)
	}
	observer := &observedRegistry{registry: registry[handler.ISchemeHandler]{value: value}}
	e.vts.SchemePluginManager = observer
	input := mutation(t, func(v map[string]any) {
		v["policy"] = base64.StdEncoding.EncodeToString([]byte("PRIVATE_BAD_POLICY"))
		v["inputs"].(map[string]any)["report"] = ""
	})
	payload, err := e.Verify(context.Background(), input)
	if kind(err) != "invalid_policy" || payload != nil || observer.calls != 0 || len(e.store.active) != 0 {
		t.Fatal("invalid local policy entered VTS appraisal")
	}
}

// Only the independent pre-migration oracle runs in a worker process.
func oracle(t *testing.T) *baselineOracle {
	t.Helper()
	b, err := newOracle(os.Getenv("CONFIDO_BASELINE_BRIDGE"))
	if err != nil {
		t.Fatal("build baseline oracle with check.py")
	}
	return b
}
func TestNativeDependenciesAndMaterials(t *testing.T) {
	raw, err := stageCall(context.Background(), 0, 1, fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	handle, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer stageCall(context.Background(), handle, 7, nil)
	if _, err := stageCall(context.Background(), handle, 5, nil); kind(err) != "internal" {
		t.Fatal("quote skipped platform dependencies")
	}
	extracted, err := stageCall(context.Background(), handle, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(extracted, []byte(`"validation":"untrusted"`)) || !bytes.Contains(extracted, []byte(`"ima_entries"`)) {
		t.Fatal("missing real untrusted evidence claims")
	}
	wrong := []byte(`{"chain":"","vcek":"","policy":""}`)
	if _, err := stageCall(context.Background(), handle, 3, wrong); kind(err) != "internal" {
		t.Fatal("selected material substitution accepted")
	}
	if _, err := stageCall(context.Background(), handle, 6, nil); kind(err) != "internal" {
		t.Fatal("appraisal skipped integrity")
	}
	if _, err := stageCall(context.Background(), 0xffffffffffffffff, 2, nil); kind(err) != "internal" {
		t.Fatal("invalid native handle accepted")
	}
}

func TestLinkedNativeArchiveIdentity(t *testing.T) {
	archive, err := os.ReadFile("../native/target/release/libconfido_native.a")
	if err != nil {
		t.Fatal("native build archive missing")
	}
	hash := sha256.Sum256(archive)
	if NativeArchiveSHA256() != hex.EncodeToString(hash[:]) {
		t.Fatal("Go build reused an older Rust archive")
	}
}

type observingScheme struct {
	handler.ISchemeHandler
	store     *requestStore
	mutation  string
	extracted bool
	integrity bool
	appraised bool
}

func (s *observingScheme) ExtractClaims(e *appraisal.Evidence, a []*comid.KeyTriple) (map[string]any, error) {
	claims, err := s.ISchemeHandler.ExtractClaims(e, a)
	if err != nil {
		return nil, err
	}
	evidence, ok := claims["evidence"].(map[string]any)
	s.extracted = ok && evidence["validation"] == "untrusted" && evidence["ima_entries"].(float64) > 0
	return claims, nil
}
func (s *observingScheme) ValidateEvidenceIntegrity(e *appraisal.Evidence, a []*comid.KeyTriple, v []*comid.ValueTriple) error {
	r, err := s.store.fromEvidence(e)
	if err != nil {
		return err
	}
	switch s.mutation {
	case "chain":
		r.anchors.Chain = []byte("substituted")
	case "vcek":
		r.anchors.Vcek = []byte("substituted")
	case "policy":
		r.anchors.Policy = []byte("substituted")
	case "reference":
		r.referenceBytes = []byte("substituted")
	}
	err = s.ISchemeHandler.ValidateEvidenceIntegrity(e, a, v)
	s.integrity = err == nil
	return err
}
func (s *observingScheme) AppraiseClaims(c map[string]any, v []*comid.ValueTriple) (*ear.AttestationResult, error) {
	result, err := s.ISchemeHandler.AppraiseClaims(c, v)
	s.appraised = err == nil
	return result, err
}
func TestHooksConsumeSelectedMaterial(t *testing.T) {
	for _, mutation := range []string{"", "chain", "vcek", "policy", "reference"} {
		t.Run(mutation, func(t *testing.T) {
			e := newTestEngine(t)
			base, err := e.vts.SchemePluginManager.LookupByMediaType(mediaType)
			if err != nil {
				t.Fatal(err)
			}
			observer := &observingScheme{ISchemeHandler: base, store: e.store, mutation: mutation}
			e.vts.SchemePluginManager = registry[handler.ISchemeHandler]{value: observer}
			result, err := e.Verify(context.Background(), fixture(t))
			if !observer.extracted {
				t.Fatal("extraction did not process actual evidence")
			}
			if mutation == "" {
				if err != nil || len(result) == 0 || !observer.integrity || !observer.appraised {
					t.Fatal("VTS did not complete staged processing")
				}
			} else {
				if kind(err) != "internal" || result != nil {
					t.Fatal("looked-up material was not consumed")
				}
			}
		})
	}
}
