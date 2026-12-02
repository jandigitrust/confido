// Package material admits operator-selected offline CoRIMs before store activation.
package material

import (
	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/profiles/azurehcl"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/services/scheme/sevsnp"
)

const Tenant = "native"
const Scheme = "SEVSNP"
const Namespace = Tenant + "/" + Scheme

func Validate(raw []byte, context string) error {
	rim, err := corim.UnmarshalAndValidateUnsignedCorimFromCBOR(raw)
	if err != nil {
		return contracts.Fail("invalid_material")
	}
	if context == "snp-platform-challenge/1" {
		return validateStandaloneMaterial(rim)
	}
	return azurehcl.ValidateMaterial(rim, context, true)
}
func validateStandaloneMaterial(rim *corim.UnsignedCorim) error {
	if rim.Profile == nil || rim.Profile.String() != sevsnp.ProfileString {
		return contracts.Fail("invalid_material")
	}
	anchors, references := 0, 0
	for _, tag := range rim.Tags {
		if tag.Number != corim.ComidTag {
			return contracts.Fail("invalid_material")
		}
		var cm comid.Comid
		if cm.FromCBOR(tag.Content) != nil {
			return contracts.Fail("invalid_material")
		}
		if cm.Triples.AttestVerifKeys != nil {
			anchors += len(*cm.Triples.AttestVerifKeys)
		}
		if cm.Triples.ReferenceValues != nil {
			references += len(cm.Triples.ReferenceValues.Values)
			for _, ref := range cm.Triples.ReferenceValues.Values {
				launchMeasurement := false
				for _, measurement := range ref.Measurements.Values {
					if measurement.Key != nil {
						key, err := measurement.Key.GetKeyUint()
						if err == nil && key == 641 && measurement.Val.Digests != nil && len(*measurement.Val.Digests) > 0 {
							launchMeasurement = true
						}
					}
				}
				if !launchMeasurement {
					return contracts.Fail("invalid_material")
				}
			}
		}
	}
	if anchors == 0 || references == 0 {
		return contracts.Fail("invalid_material")
	}
	return nil
}
