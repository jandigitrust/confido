package azurehcl

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/ima"
	"reflect"

	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/scheme/sevsnp"
)

const platformOID = "1.3.6.1.4.1.3704.3.1"

func ReferenceProfile(context string) string {
	return "tag:github.com,2026:jandigitrust/confido/" + context
}

// The composite CoRIM carries the standard SNP CoMID extensions. The handler
// additionally validates the reference relationships across the complete CoRIM.
func init() {
	parent, err := corim.NewProfileFromString(sevsnp.ProfileString)
	if err != nil {
		panic(err)
	}
	manifest, ok := corim.GetProfileManifest(parent)
	if !ok {
		panic("missing SNP CoRIM profile")
	}
	for _, context := range []string{SnapshotContext, MeasuredContext, StrictContext, PlatformContext} {
		id, err := corim.NewProfileFromString(ReferenceProfile(context))
		if err != nil {
			panic(err)
		}
		if err := corim.RegisterProfile(id, manifest.MapExtensions); err != nil {
			panic(err)
		}
	}
}

type snapshotReference struct {
	pcr, log []byte
	manifest []ima.Entry
}

func ClassOID(env comid.Environment) string {
	if env.Class == nil || env.Class.ClassID == nil {
		return ""
	}
	id, _ := env.Class.ClassID.GetOID()
	return id
}

// Compare the canonical encoded fields. The decoder also allocates bookkeeping
// for extensions on a value with no encoded extensions.
func sameValue(a, b comid.Mval) bool {
	x, err := a.MarshalCBOR()
	if err != nil {
		return false
	}
	y, err := b.MarshalCBOR()
	return err == nil && bytes.Equal(x, y)
}

func onlyDigest(m comid.Measurement, algorithm int, size int) ([]byte, bool) {
	ds := m.Val.Digests
	if ds == nil || len(*ds) != 1 || !sameValue(m.Val, comid.Mval{Digests: ds}) || m.AuthorizedBy != nil {
		return nil, false
	}
	d := (*ds)[0]
	return d.Value, d.Algorithm.IsInt() && int(d.Algorithm.Int()) == algorithm && len(d.Value) == size
}

// readSnapshotReference is shared by operator admission and VTS appraisal.
// It validates every field whose interpretation belongs to this profile.
func readSnapshotReference(ref *comid.ValueTriple, measured bool) (snapshotReference, error) {
	var out snapshotReference
	bad := contracts.Fail("invalid_material")
	keys := map[uint64]bool{}
	for _, m := range ref.Measurements.Values {
		if m.Key == nil {
			return out, bad
		}
		id, err := m.Key.GetKeyUint()
		if err != nil || keys[id] {
			return out, bad
		}
		keys[id] = true
		switch id {
		case 10, 11:
			value, ok := onlyDigest(m, 1, sha256.Size)
			if !ok {
				return out, bad
			}
			if id == 10 {
				out.pcr = value
			} else {
				out.log = value
			}
		case 12:
			v := m.Val.RawValue
			if !measured || v == nil || v.Mask() != nil || m.AuthorizedBy != nil || !sameValue(m.Val, comid.Mval{RawValue: v}) || contracts.Decode(v.Bytes(), &out.manifest) != nil {
				return out, bad
			}
			raw, err := ima.Canonical(out.manifest, true)
			if err != nil || !bytes.Equal(raw, v.Bytes()) {
				return out, bad
			}
		default:
			// Historical SNP envelopes duplicate platform fields in the snapshot
			// triple. Admission checks them against the corresponding platform.
		}
	}
	if out.pcr == nil || out.log == nil || (measured && len(out.manifest) == 0) {
		return out, bad
	}
	if measured {
		raw, _ := ima.Canonical(out.manifest, true)
		h := sha256.Sum256(raw)
		if !bytes.Equal(h[:], out.log) {
			return out, bad
		}
	}
	return out, nil
}

func ValidateMaterial(rim *corim.UnsignedCorim, selected string, legacy bool) error {
	bad := contracts.Fail("invalid_material")
	if rim == nil || rim.Profile == nil || !(rim.Profile.String() == ReferenceProfile(selected) || legacy && rim.Profile.String() == sevsnp.ProfileString) {
		return bad
	}
	platforms := map[string][]map[uint64]comid.Measurement{}
	snapshots := map[string]map[uint64]comid.Measurement{}
	anchors := 0
	for _, tag := range rim.Tags {
		var cm comid.Comid
		if tag.Number != corim.ComidTag || cm.FromCBOR(tag.Content) != nil {
			return bad
		}
		if cm.Triples.AttestVerifKeys != nil {
			anchors += len(*cm.Triples.AttestVerifKeys)
		}
		if cm.Triples.ReferenceValues == nil {
			continue
		}
		for _, ref := range cm.Triples.ReferenceValues.Values {
			env := ref.Environment
			if env.Instance == nil || env.Instance.Type() != comid.BytesType || len(env.Instance.Bytes()) != 48 {
				return bad
			}
			launch := string(env.Instance.Bytes())
			oid := ClassOID(env)
			if oid != platformOID && oid != EnvironmentOID {
				return bad
			}
			// VTS selects by exact class OID and launch bytes.
			if env.Group != nil || !reflect.DeepEqual(env.Class, comid.NewClassOID(oid)) {
				return bad
			}
			fields := map[uint64]comid.Measurement{}
			for _, m := range ref.Measurements.Values {
				if m.Key == nil {
					return bad
				}
				id, err := m.Key.GetKeyUint()
				if _, duplicate := fields[id]; err != nil || duplicate {
					return bad
				}
				fields[id] = m
			}
			if oid == platformOID {
				value, ok := onlyDigest(fields[641], 7, 48)
				if !ok || string(value) != launch {
					return bad
				}
				if selected != SnapshotContext {
					// The stock SNP matcher compares the component floors for both supported SVN tags.
					tcb := fields[647]
					if tcb.Val.SVN == nil || tcb.AuthorizedBy != nil || !sameValue(tcb.Val, comid.Mval{SVN: tcb.Val.SVN}) {
						return bad
					}
					switch tcb.Val.SVN.Value.(type) {
					case *comid.TaggedSVN, *comid.TaggedMinSVN:
					default:
						return bad
					}
				}
				for _, id := range []uint64{10, 11, 12} {
					if _, ok := fields[id]; ok {
						return bad
					}
				}
				platforms[launch] = append(platforms[launch], fields)
				continue
			}
			if _, duplicate := snapshots[launch]; duplicate {
				return bad
			}
			if _, err := readSnapshotReference(&ref, selected != SnapshotContext); err != nil {
				return err
			}
			for _, id := range []uint64{10, 11, 12} {
				delete(fields, id)
			}
			snapshots[launch] = fields
		}
	}
	if anchors == 0 || len(snapshots) == 0 || len(platforms) != len(snapshots) {
		return bad
	}
	for launch, duplicateFields := range snapshots {
		matches := false
		for _, platform := range platforms[launch] {
			equal := true
			for id, m := range duplicateFields {
				if !reflect.DeepEqual(m, platform[id]) {
					equal = false
					break
				}
			}
			if equal {
				matches = true
				break
			}
		}
		if !matches {
			return bad
		}
	}
	return nil
}

func (s *snapshotScheme) referenceContext() string {
	if s.platform {
		return PlatformContext
	}
	if s.strict {
		return StrictContext
	}
	if s.measured {
		return MeasuredContext
	}
	return SnapshotContext
}

// Keep SEVSNP as the EAR submodule and VTS store label for request v4.
func (s *snapshotScheme) GetName() string { return "confido/" + s.referenceContext() }

func (s *snapshotScheme) GetSupportedProvisioningMediaTypes() []string {
	return []string{fmt.Sprintf("application/rim+cbor; profile=%q", ReferenceProfile(s.referenceContext()))}
}

func (s *snapshotScheme) ValidateCorim(rim *corim.UnsignedCorim) (*handler.ValidateCorimResponse, error) {
	if ValidateMaterial(rim, s.referenceContext(), false) != nil {
		return &handler.ValidateCorimResponse{Message: "invalid snapshot reference material"}, nil
	}
	return &handler.ValidateCorimResponse{IsValid: true}, nil
}
