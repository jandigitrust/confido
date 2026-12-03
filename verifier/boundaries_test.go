package verifier

import (
	"context"
	"errors"
	"github.com/jandigitrust/confido/contracts"
	"os"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/ear"
	"github.com/veraison/ratsd-token/tokens"
	"github.com/veraison/services/policy"
	"github.com/veraison/services/vts/appraisal"
	"github.com/veraison/services/vts/earsigner"
)

// Mutations change admitted test material, never signed platform statements.
func materialMutation(t *testing.T, change func(*corim.UnsignedCorim, *comid.Comid)) []byte {
	t.Helper()
	var cfg Configuration
	if contracts.Decode(configFixture(t, 0), &cfg) != nil {
		t.Fatal("configuration contracts.Decode")
	}
	var rim corim.UnsignedCorim
	if rim.FromCBOR(cfg.CoRIM) != nil {
		t.Fatal("CoRIM contracts.Decode")
	}
	for i := range rim.Tags {
		var cm comid.Comid
		if cm.FromCBOR(rim.Tags[i].Content) != nil {
			t.Fatal("CoMID contracts.Decode")
		}
		change(&rim, &cm)
		raw, err := cm.ToCBOR()
		if err != nil {
			t.Fatal("CoMID encode")
		}
		rim.Tags[i].Content = raw
	}
	encoded, err := rim.ToCBOR()
	if err != nil {
		t.Fatal("CoRIM encode")
	}
	cfg.CoRIM = encoded
	return encode(cfg)
}

func TestSignatureAndShape(t *testing.T) {
	e := testEngine(t, 0)
	for _, variant := range []string{"signature", "short_report", "missing_collateral"} {
		t.Run(variant, func(t *testing.T) {
			r := requestFixture(t, e)
			var tsm tokens.TSMReport
			if tsm.FromJSON(r.Evidence) != nil {
				t.Fatal("TSM contracts.Decode")
			}
			switch variant {
			case "signature":
				tsm.OutBlob[672] ^= 1 // First signature byte in original signed report.
			case "short_report":
				tsm.OutBlob = tsm.OutBlob[:1183]
			case "missing_collateral":
				tsm.AuxBlob = nil
			}
			raw, err := tsm.ToJSON()
			if err != nil {
				t.Fatal("TSM encode")
			}
			r.Evidence = raw
			if *verifyEAR(t, e, r).Submods["SEVSNP"].Status == ear.TrustTierAffirming {
				t.Fatal("tampered evidence affirmed")
			}
		})
	}
}

func TestNativeMaterialQueries(t *testing.T) {
	for _, variant := range []string{"wrong_anchor", "wrong_subject", "wrong_reference", "missing_reference", "expired", "not_yet_valid"} {
		t.Run(variant, func(t *testing.T) {
			cfg := materialMutation(t, func(rim *corim.UnsignedCorim, cm *comid.Comid) {
				if (variant == "wrong_anchor" || variant == "wrong_subject") && cm.Triples.AttestVerifKeys == nil {
					return
				}
				if (variant == "wrong_reference" || variant == "missing_reference") && cm.Triples.ReferenceValues == nil {
					return
				}
				switch variant {
				case "wrong_anchor":
					base := testEngine(t, 0)
					r := requestFixture(t, base)
					var tsm tokens.TSMReport
					if tsm.FromJSON(r.Evidence) != nil {
						t.Fatal("TSM")
					}
					var table abi.CertTable
					if table.Unmarshal(tsm.AuxBlob) != nil {
						t.Fatal("cert table")
					}
					// A real ASK is not the admitted ARK even under the same selector.
					key, err := comid.NewPKIXBase64Cert(string(table.Proto().GetAskCert()))
					if err != nil {
						t.Fatal("certificate")
					}
					(*cm.Triples.AttestVerifKeys)[0].VerifKeys = comid.CryptoKeys{key}
				case "wrong_subject":
					v := "different vendor"
					(*cm.Triples.AttestVerifKeys)[0].Environment.Class.Vendor = &v
				case "wrong_reference":
					for i := range cm.Triples.ReferenceValues.Values[0].Measurements.Values {
						m := &cm.Triples.ReferenceValues.Values[0].Measurements.Values[i]
						if m.Val.Digests != nil {
							(*m.Val.Digests)[0].Value[0] ^= 1
						}
					}
				case "missing_reference":
					instance, err := comid.NewBytesInstance(make([]byte, 48))
					if err != nil {
						t.Fatal("instance")
					}
					cm.Triples.ReferenceValues.Values[0].Environment.Instance = instance
				case "expired":
					rim.SetRimValidity(time.Now().Add(-time.Hour), nil)
				case "not_yet_valid":
					notBefore := time.Now().Add(time.Hour)
					rim.SetRimValidity(time.Now().Add(2*time.Hour), &notBefore)
				}
			})
			e, err := New(testSigner(t), cfg)
			if err != nil {
				t.Fatal("material admission", err)
			}
			defer e.Close()
			if *verifyEAR(t, e, requestFixture(t, e)).Submods["SEVSNP"].Status == ear.TrustTierAffirming {
				t.Fatal("material selection affirmed")
			}
		})
	}
}

func TestMaterialAdmissionAndServiceFailure(t *testing.T) {
	cfg := materialMutation(t, func(_ *corim.UnsignedCorim, cm *comid.Comid) {
		if cm.Triples.ReferenceValues != nil {
			measurements := &cm.Triples.ReferenceValues.Values[0].Measurements.Values
			kept := (*measurements)[:0]
			for _, m := range *measurements {
				key, _ := m.Key.GetKeyUint()
				if key != 641 {
					kept = append(kept, m)
				}
			}
			*measurements = kept
		}
	})
	if _, err := New(testSigner(t), cfg); err == nil {
		t.Fatal("reference without launch measurement admitted")
	}
	e := testEngine(t, 0)
	r := requestFixture(t, e)
	r.MaterialSHA256 = "unadmitted"
	if _, err := e.Verify(t.Context(), encode(r)); err == nil {
		t.Fatal("material swapping")
	}
	if e.material.Fini() != nil {
		t.Fatal("store fault setup")
	}
	// A closed service is an invocation failure, not an empty-reference EAR.
	if raw, err := e.Verify(t.Context(), encode(requestFixture(t, e))); err == nil || len(raw) != 0 {
		t.Fatal("store failure converted to appraisal")
	}
}

type failedAgent struct{ policy.IAgent }

func (f failedAgent) Evaluate(context.Context, map[string]any, *appraisal.Context, *policy.Policy, string, *ear.Appraisal, []*comid.ValueTriple) (*ear.Appraisal, error) {
	return nil, errors.New("test evaluation failure")
}

func TestPolicyEngineFailure(t *testing.T) {
	e := testEngine(t, 0)
	if e.policies.Agent.Validate(t.Context(), "not valid rego {") == nil {
		t.Fatal("invalid rules compiled")
	}
	e.policies.Agent = failedAgent{e.policies.Agent}
	if raw, err := e.Verify(t.Context(), encode(requestFixture(t, e))); err == nil || len(raw) != 0 {
		t.Fatal("policy failure converted to appraisal")
	}
}

type faultySigner struct {
	earsigner.IEarSigner
	fault string
}

func (s faultySigner) Sign(r ear.AttestationResult) ([]byte, error) {
	switch s.fault {
	case "failure":
		return nil, errors.New("test signer failure")
	case "signature":
		return []byte("invalid signature"), nil
	case "nonce":
		value := "swapped"
		r.Nonce = &value
	case "association":
		for _, app := range r.Submods {
			(*app.VeraisonAnnotatedEvidence)["confido-native-v3"] = map[string]any{"context": "another context"}
		}
	case "material_hash":
		for _, app := range r.Submods {
			(*app.VeraisonAnnotatedEvidence)["confido-native-v3"].(map[string]any)["material_sha256"] = "swapped"
		}
	case "child":
		r.Submods["OTHER"] = r.Submods["SEVSNP"]
		delete(r.Submods, "SEVSNP")
	}
	return s.IEarSigner.Sign(r)
}
func TestResultAssociationAndSignerFailures(t *testing.T) {
	for _, fault := range []string{"failure", "signature", "nonce", "association", "material_hash", "child"} {
		t.Run(fault, func(t *testing.T) {
			e := testEngine(t, 0)
			e.signer = faultySigner{e.signer, fault}
			if raw, err := e.Verify(t.Context(), encode(requestFixture(t, e))); err == nil || len(raw) != 0 {
				t.Fatal("invalid finalized result accepted")
			}
		})
	}
}

func TestConcurrentMaterialIsolation(t *testing.T) {
	good := testEngine(t, 0)
	badConfig := materialMutation(t, func(_ *corim.UnsignedCorim, cm *comid.Comid) {
		if cm.Triples.AttestVerifKeys != nil {
			value := "unrelated vendor"
			(*cm.Triples.AttestVerifKeys)[0].Environment.Class.Vendor = &value
		}
	})
	bad, err := New(testSigner(t), badConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	results := make(chan bool, 12)
	for i := 0; i < 12; i++ {
		e, positive := good, true
		if i%2 != 0 {
			e, positive = bad, false
		}
		request := encode(requestFixture(t, e))
		go func() {
			raw, err := e.Verify(context.Background(), request)
			if err != nil {
				results <- false
				return
			}
			alg, pub, _ := e.signer.GetEARSigningPublicKey()
			var result ear.AttestationResult
			if result.Verify(raw, alg, pub) != nil {
				results <- false
				return
			}
			results <- (*result.Submods["SEVSNP"].Status == ear.TrustTierAffirming) == positive
		}()
	}
	for i := 0; i < 12; i++ {
		if !<-results {
			t.Fatal("material isolation")
		}
	}
}

func TestBadSignerAdmissionAndClosedEngine(t *testing.T) {
	if _, err := New(faultySigner{testSigner(t), "failure"}, configFixture(t, 0)); err == nil {
		t.Fatal("invalid signer admitted")
	}
	e := testEngine(t, 0)
	request := encode(requestFixture(t, e))
	if e.Close() != nil || e.Close() != nil {
		t.Fatal("idempotent close")
	}
	if _, err := e.Verify(t.Context(), request); err == nil {
		t.Fatal("closed engine accepted work")
	}
}

// These upstream negative CoRIMs distinguish profile validation from parsing.
func TestRegisteredProfileAdmission(t *testing.T) {
	for _, variant := range []string{"bad-ta-no-vendor", "bad-ta-no-model", "bad-refval-no-key", "bad-refval-key"} {
		t.Run(variant, func(t *testing.T) {
			raw, err := os.ReadFile("../.deps/services/scheme/sevsnp/test/corim/corim-sevsnp-" + variant + ".cbor")
			if err != nil {
				t.Fatal("fixture")
			}
			min := uint32(0)
			if e, err := New(testSigner(t), encode(Configuration{SchemaVersion: 1, CoRIM: raw, Model: Model{ID: ModelID, MinimumGuestSVN: &min}})); err == nil {
				e.Close()
				t.Fatal("invalid profile admitted")
			}
		})
	}
}
