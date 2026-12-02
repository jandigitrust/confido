package verifier

import (
	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/profiles/azurehcl"
	"testing"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/ear"
)

func TestMeasuredReferenceAdmission(t *testing.T) {
	for _, strict := range []bool{false, true} {
		name := MeasuredContext
		var options *strictFixture
		if strict {
			name = StrictContext
			options = &strictFixture{}
		}
		t.Run(name, func(t *testing.T) {
			raw, evidence, nonce := signFixture(t, true, nil, tpm2.AlgSHA256, options)
			for _, variant := range []string{"valid", "missing_floor", "duplicate_floor", "ambiguous_snapshot"} {
				t.Run(variant, func(t *testing.T) {
					var cfg Configuration
					if contracts.Decode(raw, &cfg) != nil {
						t.Fatal("configuration fixture")
					}
					var rim corim.UnsignedCorim
					if rim.FromCBOR(cfg.CoRIM) != nil {
						t.Fatal("CoRIM fixture")
					}
					for i, tag := range rim.Tags {
						var cm comid.Comid
						if cm.FromCBOR(tag.Content) != nil {
							t.Fatal("CoMID fixture")
						}
						if cm.Triples.ReferenceValues == nil {
							continue
						}
						for n := range cm.Triples.ReferenceValues.Values {
							ref := &cm.Triples.ReferenceValues.Values[n]
							oid, _ := ref.Environment.Class.ClassID.GetOID()
							if oid == azurehcl.EnvironmentOID {
								if variant == "ambiguous_snapshot" {
									cm.Triples.ReferenceValues.Values = append(cm.Triples.ReferenceValues.Values, *ref)
								}
								continue
							}
							values := make([]comid.Measurement, 0, len(ref.Measurements.Values))
							for _, m := range ref.Measurements.Values {
								id, _ := m.Key.GetKeyUint()
								if id == 647 && variant == "missing_floor" {
									continue
								}
								values = append(values, m)
								if id == 647 && variant == "duplicate_floor" {
									values = append(values, m)
								}
							}
							ref.Measurements.Values = values
						}
						rim.Tags[i].Content, _ = cm.ToCBOR()
					}
					cfg.CoRIM, _ = rim.ToCBOR()
					engine, err := New(testSigner(t), encode(cfg))
					if variant != "valid" {
						if err == nil {
							engine.Close()
							t.Fatal("invalid material became ready")
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					defer engine.Close()
					result := verifyEAR(t, engine, Request{4, name, nonce, encode(evidence), engine.materialSHA256, engine.modelSHA256})
					if *result.Submods["SEVSNP"].Status != ear.TrustTierAffirming {
						t.Fatal("valid admitted reference failed")
					}
				})
			}
		})
	}
}
