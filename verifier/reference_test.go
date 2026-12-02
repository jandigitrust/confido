package verifier

import (
	"bytes"
	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/profiles/azurehcl"
	"testing"

	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/ear"
)

// Use complete enrolled CoRIMs so construction and the handler provisioning
// hook exercise the same material rules as normal appraisal.
func TestCompositeReferenceAdmission(t *testing.T) {
	raw, ev, nonce := makeSnapshot(t, true, nil)
	var config Configuration
	if contracts.Decode(raw, &config) != nil {
		t.Fatal("fixture configuration")
	}
	original := config.CoRIM
	signer := testSigner(t)
	for _, variant := range []string{"valid", "minimal", "missing-tcb", "duplicate-key", "duplicate-environment", "missing-log", "wrong-algorithm", "mask", "noncanonical", "hash-conflict", "unknown-class", "contradictory-platform", "missing-platform", "mixed-profile"} {
		t.Run(variant, func(t *testing.T) {
			var rim corim.UnsignedCorim
			if rim.FromCBOR(original) != nil {
				t.Fatal("fixture CoRIM")
			}
			rim.Profile, _ = corim.NewProfileFromString(azurehcl.ReferenceProfile(MeasuredContext))
			for i, tag := range rim.Tags {
				var cm comid.Comid
				if cm.FromCBOR(tag.Content) != nil {
					t.Fatal("fixture CoMID")
				}
				refs := cm.Triples.ReferenceValues
				if refs == nil {
					continue
				}
				for n := range refs.Values {
					r := &refs.Values[n]
					if variant == "missing-tcb" || (variant == "minimal" && azurehcl.ClassOID(r.Environment) == azurehcl.EnvironmentOID) {
						kept := make([]comid.Measurement, 0, len(r.Measurements.Values))
						for _, m := range r.Measurements.Values {
							id, _ := m.Key.GetKeyUint()
							if variant == "missing-tcb" && id == 647 || variant == "minimal" && (id != 10 && id != 11 && id != 12) {
								continue
							}
							kept = append(kept, m)
						}
						r.Measurements.Values = kept
					}
					if azurehcl.ClassOID(r.Environment) != azurehcl.EnvironmentOID {
						continue
					}
					for k, m := range r.Measurements.Values {
						id, _ := m.Key.GetKeyUint()
						if id == 12 {
							switch variant {
							case "missing-log":
								r.Measurements.Values = append(r.Measurements.Values[:k], r.Measurements.Values[k+1:]...)
							case "duplicate-key":
								r.Measurements.Values = append(r.Measurements.Values, m)
							case "noncanonical":
								r.Measurements.Values[k].Val.RawValue = comid.NewRawValueFromBytes(append([]byte(" "), m.Val.RawValue.Bytes()...))
							case "mask":
								mask := []byte{255}
								r.Measurements.Values[k].Val.RawValueMask = &mask
							}
						}
						if id == 11 && variant == "hash-conflict" {
							(*m.Val.Digests)[0].Value[0] ^= 1
						}
						if id == 10 && variant == "wrong-algorithm" {
							v := comid.Digests{*comid.NewDigestIntAlg(7, bytes.Repeat([]byte{7}, 48))}
							r.Measurements.Values[k].Val.Digests = &v
						}
						if id == 647 && variant == "contradictory-platform" {
							r.Measurements.Values[k].Val.SVN = comid.MustNewTaggedMinSVN(99)
						}
					}
					switch variant {
					case "duplicate-environment":
						refs.Values = append(refs.Values, *r)
					case "unknown-class":
						r.Environment.Class = comid.NewClassOID("1.3.6.1.4.1.57264.1.19.99")
					case "missing-platform":
						refs.Values = []comid.ValueTriple{*r}
					}
				}
				rim.Tags[i].Content, _ = cm.ToCBOR()
			}
			if variant == "mixed-profile" {
				rim.Profile, _ = corim.NewProfileFromString(azurehcl.ReferenceProfile(StrictContext))
			}
			cfg := config
			cfg.CoRIM, _ = rim.ToCBOR()
			scheme := azurehcl.New(MeasuredContext, nil, nil, nil)
			hook, err := scheme.ValidateCorim(&rim)
			if err != nil || hook.IsValid != (variant == "valid" || variant == "minimal") {
				t.Fatal("unexpected provisioning outcome")
			}
			e, err := New(signer, encode(cfg))
			if variant != "valid" && variant != "minimal" {
				if e != nil || err == nil {
					t.Fatal("admitted malformed material")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			out := verifyEAR(t, e, Request{4, MeasuredContext, nonce, encode(ev), e.materialSHA256, e.modelSHA256})
			if *out.Submods["SEVSNP"].Status != ear.TrustTierAffirming {
				t.Fatal("declared composite material failed")
			}
		})
	}
}
