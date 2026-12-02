package verifier

import (
	"github.com/google/go-sev-guest/abi"
	"github.com/veraison/corim/comid"
	"github.com/veraison/ear"
	"github.com/veraison/ratsd-token/tokens"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/vts/appraisal"
)

// scopedScheme delegates all evidence processing to a fresh upstream SNP scheme.
// Its only facts extension projects authenticated report fields to the fixed model.
type scopedScheme struct {
	handler.ISchemeHandler
	data     []byte
	verified bool
}

func (s *scopedScheme) GetTrustAnchorIDs(e *appraisal.Evidence) (ids []*comid.Environment, err error) {
	// Upstream derives a selector by indexing the evidence certificate's subject
	// organization. Malformed evidence must not crash a native embedding.
	defer func() {
		if recover() != nil {
			ids = nil
			err = handler.BadEvidence("invalid SNP evidence")
		}
	}()
	var tsm tokens.TSMReport
	if tsm.FromJSON(e.Data) != nil || len(tsm.OutBlob) != abi.ReportSize {
		return nil, handler.BadEvidence("invalid SNP report shape")
	}
	return s.ISchemeHandler.GetTrustAnchorIDs(e)
}
func (s *scopedScheme) ValidateEvidenceIntegrity(e *appraisal.Evidence, a []*comid.KeyTriple, v []*comid.ValueTriple) error {
	if err := s.ISchemeHandler.ValidateEvidenceIntegrity(e, a, v); err != nil {
		return err
	}
	s.verified = true
	return nil
}
func (s *scopedScheme) AppraiseClaims(claims map[string]any, refs []*comid.ValueTriple) (*ear.AttestationResult, error) {
	if !s.verified {
		return nil, internal()
	}
	result, err := s.ISchemeHandler.AppraiseClaims(claims, refs)
	if err != nil {
		return nil, err
	}
	var tsm tokens.TSMReport
	if tsm.FromJSON(s.data) != nil {
		return nil, internal()
	}
	report, err := abi.ReportToProto(tsm.OutBlob)
	if err != nil {
		return nil, internal()
	}
	policy, err := abi.ParseSnpPolicy(report.Policy)
	if err != nil {
		return nil, handler.BadEvidence("invalid signed policy")
	}
	claims["confido_authenticated_v1"] = map[string]any{"verified": true, "guest_svn": report.GuestSvn, "vmpl": report.Vmpl, "debug": policy.Debug, "migration": policy.MigrateMA}
	// Both references share the original extracted map; OPA sees this extension
	// only after VTS has successfully completed signature and nonce verification.
	return result, nil
}
