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
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/corim/comid"
	"github.com/veraison/ear"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/proto"
	"github.com/veraison/services/vts/appraisal"
	"github.com/veraison/services/vts/earsigner"
	"github.com/veraison/services/vts/trustedservices"
)

func bridgePath(t *testing.T) string {
	t.Helper()
	path := os.Getenv("CONFIDO_BRIDGE")
	if path == "" {
		var err error
		path, err = filepath.Abs("../bridge/target/debug/confido-veraison-bridge")
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("build the Rust bridge before testing")
	}
	return path
}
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
	e, err := New(bridgePath(t), signer)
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
	oracle, err := newBridge(path)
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
		expected[i], err = e.bridge.invoke(context.Background(), "verify", input)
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
	b, err := e.store.admit(context.Background(), []byte("another snapshot"))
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
	s := &confidoScheme{store: e.store, bridge: e.bridge}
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

func TestBridgeProtocolAndProcessFailures(t *testing.T) {
	for name, body := range map[string]string{
		"crash":          "sys.stderr.write('PRIVATE_BRIDGE_FAILURE'); sys.exit(7)",
		"bad-json":       "print('PRIVATE_BRIDGE_FAILURE')",
		"wrong-version":  "print('{\"bridge_version\":2,\"payload_base64\":\"\"}')",
		"unknown-kind":   "print('{\"bridge_version\":1,\"kind\":\"PRIVATE_BRIDGE_FAILURE\"}')",
		"invalid-result": "print('{\"bridge_version\":1,\"payload_base64\":\"e30=\"}')",
		"oversize":       "sys.stdout.write('x' * (25 * 1024 * 1024))",
		"technical":      "print('{\"bridge_version\":1,\"kind\":\"internal\"}')",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bridge")
			if err := os.WriteFile(path, []byte("#!/usr/bin/env python3\nimport sys,time\nsys.stdin.buffer.read()\n"+body+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			bridge, err := newBridge(path)
			if err != nil {
				t.Fatal(err)
			}
			result, err := bridge.invoke(context.Background(), "verify", fixture(t))
			if kind(err) != "internal" || result != nil {
				t.Fatal("technical bridge failure returned an appraisal")
			}
			if bytes.Contains([]byte(err.Error()), []byte("PRIVATE")) {
				t.Fatal("private bridge diagnostics leaked")
			}
		})
	}
	t.Run("deadline", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bridge")
		if err := os.WriteFile(path, []byte("#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n"), 0700); err != nil {
			t.Fatal(err)
		}
		bridge, _ := newBridge(path)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := bridge.invoke(ctx, "verify", fixture(t))
		if kind(err) != "internal" || time.Since(start) > 3*time.Second {
			t.Fatal("bridge exceeded cancellation budget")
		}
	})
}

func TestBridgeFailureInsideVTS(t *testing.T) {
	for _, reply := range []string{`{"bridge_version":1,"kind":"internal"}`, `PRIVATE_BRIDGE_FAILURE`} {
		e := newTestEngine(t)
		path := filepath.Join(t.TempDir(), "bridge")
		script := "#!/usr/bin/env python3\nimport sys\nsys.stdin.buffer.read()\nif sys.argv[1]=='validate-request':\n print('{\"bridge_version\":1,\"payload_base64\":\"\"}')\nelse:\n print('" + reply + "')\n"
		if os.WriteFile(path, []byte(script), 0700) != nil {
			t.Fatal("cannot write bridge fixture")
		}
		e.bridge.path = path
		payload, err := e.Verify(context.Background(), fixture(t))
		if kind(err) != "internal" || payload != nil || len(e.store.active) != 0 {
			t.Fatal("VTS bridge failure became an appraisal or retained material")
		}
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
	want, err := e.bridge.invoke(context.Background(), "verify", fixture(t))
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

func TestBridgeOutputBudgetDuringPipeCopy(t *testing.T) {
	var output cappedBuffer
	// Hide WriterTo as an OS pipe reader does. An accidental ReaderFrom on
	// the destination must not bypass the budget while consuming a response.
	reader := struct{ io.Reader }{Reader: bytes.NewReader(bytes.Repeat([]byte{' '}, maxBridgeReply+1))}
	_, err := io.Copy(&output, reader)
	if err == nil || output.buffer.Len() > maxBridgeReply {
		t.Fatal("pipe copy bypassed the bridge output budget")
	}
}
