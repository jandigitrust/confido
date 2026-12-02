// Package veraison adapts the pinned upstream VTS for transport-free appraisal.
package veraison

import (
	"github.com/veraison/services/handler"
	"github.com/veraison/services/vts/earsigner"
	"github.com/veraison/services/vts/endorsementstore"
	"github.com/veraison/services/vts/policymanager"
	"github.com/veraison/services/vts/trustedservices"
	"go.uber.org/zap"
)

// Store retains upstream store dispatch and error handling for the engine's
// admitted store plugin. All appraisals borrow this immutable selection.
func Store(material handler.IEndorsementStorePlugin) (handler.IEndorsementStore, error) {
	return endorsementstore.CreateEndorsementStore([]string{material.GetName()}, registry[handler.IEndorsementStorePlugin]{material}, zap.NewNop().Sugar())
}

// Appraiser receives a fresh scheme and association signer for each invocation.
func Appraiser(scheme handler.ISchemeHandler, store handler.IEndorsementStore, policies *policymanager.PolicyManager, signer earsigner.IEarSigner) trustedservices.Appraiser {
	return trustedservices.NewEmbeddedAppraiser(registry[handler.ISchemeHandler]{scheme}, store, policies, signer, zap.NewNop().Sugar())
}
