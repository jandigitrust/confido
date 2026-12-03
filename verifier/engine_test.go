package verifier

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"sync"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/ear"
	"github.com/veraison/services/policy"
	"github.com/veraison/services/vts/appraisal"
	"github.com/veraison/services/vts/earsigner"
)

func testSigner(t *testing.T) *earsigner.JWT {
	t.Helper()
	_, p, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := jwk.Import(p)
	raw, _ := json.Marshal(key)
	s := &earsigner.JWT{}
	if s.Init(earsigner.Cfg{Alg: "EdDSA"}, raw) != nil {
		t.Fatal("signer")
	}
	return s
}
func configFixture(t *testing.T, min uint32) []byte {
	t.Helper()
	raw, err := os.ReadFile("../.deps/services/scheme/sevsnp/test/corim/corim-sevsnp-valid.cbor")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(Configuration{SchemaVersion: 1, CoRIM: raw, Model: Model{ID: ModelID, MinimumGuestSVN: &min}})
	return b
}
func testEngine(t *testing.T, min uint32) *Engine {
	t.Helper()
	e, err := New(testSigner(t), configFixture(t, min))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e
}
func requestFixture(t *testing.T, e *Engine) Request {
	t.Helper()
	raw, err := os.ReadFile("../.deps/services/scheme/sevsnp/test/evidence/sevsnp-tsm-report.json")
	if err != nil {
		t.Fatal(err)
	}
	nonce, _ := hex.DecodeString("4d4944424e48323869696f69736a5079787878787878787878787878787878784d4944424e48323869696f69736a507978787878787878787878787878787878")
	return Request{3, Context, nonce, raw, e.materialSHA256, e.modelSHA256}
}
func encode(v any) []byte { b, _ := json.Marshal(v); return b }
func verifyEAR(t *testing.T, e *Engine, r Request) *ear.AttestationResult {
	t.Helper()
	raw, err := e.Verify(context.Background(), encode(r))
	if err != nil {
		t.Fatal(err)
	}
	alg, key, _ := e.signer.GetEARSigningPublicKey()
	var result ear.AttestationResult
	if result.Verify(raw, alg, key) != nil {
		t.Fatal("signature")
	}
	return &result
}
func TestRealSNP(t *testing.T) {
	e := testEngine(t, 0)
	r := requestFixture(t, e)
	result := verifyEAR(t, e, r)
	t.Log("native status", *result.Submods["SEVSNP"].Status)
	if *result.Submods["SEVSNP"].Status != ear.TrustTierAffirming {
		t.Fatal("upstream fixture did not affirm")
	}
	r.Nonce = bytes.Repeat([]byte{3}, 64)
	if *verifyEAR(t, e, r).Submods["SEVSNP"].Status == ear.TrustTierAffirming {
		t.Fatal("wrong challenge affirmed")
	}
}
func TestPolicyAndIsolation(t *testing.T) {
	a := testEngine(t, 0)
	b := testEngine(t, 0xffffffff)
	r := requestFixture(t, a)
	if *verifyEAR(t, b, requestFixture(t, b)).Submods["SEVSNP"].Status != ear.TrustTierContraindicated {
		t.Fatal("Rego restriction not executed")
	}
	r.ModelSHA256 = b.modelSHA256
	if _, err := a.Verify(context.Background(), encode(r)); err == nil {
		t.Fatal("policy swap")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e := a
			if i%2 != 0 {
				e = b
			}
			raw, err := e.Verify(context.Background(), encode(requestFixture(t, e)))
			if err != nil || len(raw) == 0 {
				t.Error("concurrent appraisal")
			}
		}(i)
	}
	wg.Wait()
	a.policies.Store.Del(policy.PolicyKey{TenantId: "native", Scheme: "SEVSNP", Name: "opa"})
	if _, err := a.Verify(context.Background(), encode(requestFixture(t, a))); err == nil {
		t.Fatal("missing policy accepted")
	}
}
func TestUnsupportedContexts(t *testing.T) {
	e := testEngine(t, 0)
	r := requestFixture(t, e)
	for _, c := range []string{"azure-snp-vtpm-ima/1", "tls-session/1"} {
		r.Context = c
		if _, err := e.Verify(context.Background(), encode(r)); err == nil {
			t.Fatal("unsupported context")
		}
	}
}

func TestMain(m *testing.M) {
	InitializeRuntime()
	os.Exit(m.Run())
}

// Unit inputs are established-fact projections, not counterfeit SNP statements.
// They exercise the actual PolicyManager -> Agent -> OPA update contract.
func TestModelRestrictions(t *testing.T) {
	e := testEngine(t, 3)
	for _, field := range []string{"guest_svn", "vmpl", "debug", "migration", "verified", "missing_debug", "missing_migration"} {
		t.Run(field, func(t *testing.T) {
			facts := map[string]any{"verified": true, "guest_svn": uint32(3), "vmpl": uint32(0), "debug": false, "migration": false}
			switch field {
			case "guest_svn":
				facts[field] = uint32(2)
			case "vmpl":
				facts[field] = uint32(1)
			case "verified":
				facts[field] = false
			case "missing_debug":
				delete(facts, "debug")
			case "missing_migration":
				delete(facts, "migration")
			default:
				facts[field] = true
			}
			ctx := appraisal.NewContext(&appraisal.Evidence{TenantID: "native", Nonce: make([]byte, 64)})
			if ctx.SetScheme("SEVSNP") != nil {
				t.Fatal("scheme")
			}
			ctx.Claims = map[string]any{"confido_authenticated_v1": facts}
			if e.policies.Evaluate(context.Background(), ctx, nil) != nil {
				t.Fatal("OPA evaluation")
			}
			ctx.Result.UpdateStatusFromTrustVector()
			if *ctx.Result.Submods["SEVSNP"].Status != ear.TrustTierContraindicated {
				t.Fatal("restriction not enforced")
			}
		})
	}
}
