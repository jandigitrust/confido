package veraison

import (
	"encoding/base64"

	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/ear"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/vts/appraisal"
)

const (
	schemeName       = "confido"
	mediaType        = "application/vnd.confido.verification-input-v2+json"
	payloadClaim     = "confido-payload-base64"
	digestClaim      = "confido-request-sha256"
	associationClaim = "confido-association"
)

// confidoScheme delegates the complete ordered check pipeline to Rust in VTS's
// integrity stage. EAR carries the original result; its native tier is not used
// to reconstruct Confido's richer statuses, reasons, checks or coverage.
type confidoScheme struct {
	pluginInfo
	store  *requestStore
	bridge *processBridge
}

var _ handler.ISchemeHandler = (*confidoScheme)(nil)

func (*confidoScheme) GetSupportedVerificationMediaTypes() []string { return []string{mediaType} }
func (*confidoScheme) GetSupportedProvisioningMediaTypes() []string { return nil }
func (*confidoScheme) ValidateCorim(*corim.UnsignedCorim) (*handler.ValidateCorimResponse, error) {
	return nil, handler.ErrUnsupported
}

func (s *confidoScheme) GetTrustAnchorIDs(e *appraisal.Evidence) ([]*comid.Environment, error) {
	r, err := s.store.fromEvidence(e)
	if err != nil {
		return nil, err
	}
	return []*comid.Environment{r.env}, nil
}
func (s *confidoScheme) ExtractClaims(e *appraisal.Evidence, anchors []*comid.KeyTriple) (map[string]any, error) {
	r, err := s.store.fromEvidence(e)
	if err != nil {
		return nil, err
	}
	if len(anchors) != 1 || anchors[0] != r.anchor {
		return nil, internal()
	}
	return map[string]any{associationClaim: r.id}, nil
}
func (s *confidoScheme) fromClaims(claims map[string]any) (*admittedRequest, error) {
	id, ok := claims[associationClaim].(string)
	if !ok || len(claims) != 1 {
		return nil, internal()
	}
	return s.store.get(id)
}
func (s *confidoScheme) GetReferenceValueIDs(anchors []*comid.KeyTriple, claims map[string]any) ([]*comid.Environment, error) {
	r, err := s.fromClaims(claims)
	if err != nil {
		return nil, err
	}
	if len(anchors) != 1 || anchors[0] != r.anchor {
		return nil, internal()
	}
	return []*comid.Environment{r.env}, nil
}
func (s *confidoScheme) ValidateEvidenceIntegrity(e *appraisal.Evidence, anchors []*comid.KeyTriple, references []*comid.ValueTriple) error {
	r, err := s.store.fromEvidence(e)
	if err != nil {
		return err
	}
	if len(anchors) != 1 || anchors[0] != r.anchor || len(references) != 1 || references[0] != r.reference {
		return internal()
	}
	// All crypto, binding, platform, measurement and pin checks retain their
	// original order. A negative appraisal is data, never BadEvidenceError.
	result, err := s.bridge.invoke(r.ctx, "verify", r.input)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.result != nil {
		return internal()
	}
	r.result = result
	return nil
}
func (s *confidoScheme) AppraiseClaims(claims map[string]any, references []*comid.ValueTriple) (*ear.AttestationResult, error) {
	r, err := s.fromClaims(claims)
	if err != nil {
		return nil, err
	}
	if len(references) != 1 || references[0] != r.reference {
		return nil, internal()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.result == nil {
		return nil, internal()
	}
	result := ear.NewAttestationResult(schemeName, "confido-hosted-v1", "JAN DIGITRUST")
	// Leave the EAR vector unasserted. Only the enclosed Confido payload is
	// authoritative; projecting its checks to AR4SI would add new semantics.
	annotations := map[string]any{payloadClaim: base64.StdEncoding.EncodeToString(r.result), digestClaim: r.digest, associationClaim: r.id}
	result.Submods[schemeName].VeraisonAnnotatedEvidence = &annotations
	return result, nil
}
