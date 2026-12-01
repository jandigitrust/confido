package veraison

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"

	"github.com/spf13/viper"
	"github.com/veraison/ear"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/kvstore"
	"github.com/veraison/services/policy"
	"github.com/veraison/services/proto"
	"github.com/veraison/services/vts/earsigner"
	"github.com/veraison/services/vts/policymanager"
	"github.com/veraison/services/vts/trustedservices"
	"go.uber.org/zap"
)

// Engine owns an isolated VTS with only the Confido scheme and request store.
// Calls may run concurrently; each has its own admission and immutable inputs.
type Engine struct {
	vts    *trustedservices.GRPC
	store  *requestStore
	bridge *processBridge
	signer earsigner.IEarSigner
}

// New constructs the real upstream VTS pipeline. The supplied signer must be
// initialized and safe for concurrent use (the supported service uses JWT).
func New(bridgePath string, signer earsigner.IEarSigner) (*Engine, error) {
	bridge, err := newBridge(bridgePath)
	if err != nil || signer == nil {
		return nil, internal()
	}
	alg, publicKey, err := signer.GetEARSigningPublicKey()
	if err != nil {
		return nil, internal()
	}
	probe := ear.NewAttestationResult(schemeName, "confido-hosted-v1", "JAN DIGITRUST")
	signed, err := signer.Sign(*probe)
	if err != nil || probe.Verify(signed, alg, publicKey) != nil {
		return nil, internal()
	}
	store := newStore()
	scheme := &confidoScheme{pluginInfo: pluginInfo{name: "confido-scheme"}, store: store, bridge: bridge}
	// VTS logs whole appraisals at Info and claims at Debug. Suppress those
	// internal logs; host applications may record safe categories separately.
	logger := zap.NewNop().Sugar()
	memory := &kvstore.Memory{}
	if err := memory.Init(viper.New(), logger); err != nil {
		return nil, internal()
	}
	// This private, empty policy store has no operator/configuration ingress.
	// VTS still executes PolicyManager.Evaluate; no additional OPA rule can
	// override the caller-selected Rust policy or rewrite the EAR payload.
	policies, err := policymanager.New(viper.New(), &policy.Store{KVStore: memory, Logger: logger}, logger)
	if err != nil {
		return nil, internal()
	}
	vts := trustedservices.NewGRPC(
		registry[handler.ISchemeHandler]{value: scheme},
		registry[handler.IEndorsementStorePlugin]{value: store},
		policies, signer, nil, []string{store.GetName()}, logger,
	).(*trustedservices.GRPC)
	// This upstream revision rejects port 0 in its configuration validator.
	// Ask the OS for a free loopback port, then let VTS bind it during Init.
	// A competing bind causes a startup failure, never a fallback appraiser.
	probeListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, internal()
	}
	address := probeListener.Addr().String()
	if err := probeListener.Close(); err != nil {
		return nil, internal()
	}
	cfg := viper.New()
	cfg.Set("server-addr", address)
	cfg.Set("listen-addr", address)
	cfg.Set("tls", false)
	if err := vts.Init(cfg); err != nil {
		return nil, internal()
	}
	// Upstream Init also opens a gRPC listener. This embedding invokes the
	// same GetAttestation implementation in-process, so never serves it.
	if err := vts.Socket.Close(); err != nil {
		_ = vts.Close()
		return nil, internal()
	}
	return &Engine{vts: vts, store: store, bridge: bridge, signer: signer}, nil
}

// Close releases the VTS. The caller first stops accepting and drains requests.
func (e *Engine) Close() error { return e.vts.Close() }

// ValidateConfiguration retains prepared-configuration-v1's early checks,
// without provisioning material, caching a verdict or appraising evidence.
func (e *Engine) ValidateConfiguration(ctx context.Context, config []byte) error {
	_, err := e.bridge.invoke(ctx, "validate-configuration", config)
	return err
}

// Verify accepts invocation-v2 and returns the unchanged serialized Confido
// result, including completed negative appraisals. No fallback backend exists.
func (e *Engine) Verify(ctx context.Context, input []byte) ([]byte, error) {
	if len(input) > MaxBundle {
		return nil, &Failure{Kind: "resource_limit"}
	}
	input = bytes.Clone(input)
	// Reject invalid local policy/context before admission and VTS effects.
	if _, err := e.bridge.invoke(ctx, "validate-request", input); err != nil {
		return nil, err
	}
	r, err := e.store.admit(ctx, input)
	if err != nil {
		return nil, err
	}
	defer e.store.remove(r.id)
	response, err := e.vts.GetAttestation(ctx, &proto.AttestationToken{
		TenantId: r.id, Data: r.input, MediaType: mediaType, Nonce: r.env.Instance.Bytes(),
	})
	if err != nil {
		var failure *Failure
		if errors.As(err, &failure) {
			return nil, failure
		}
		return nil, internal()
	}
	if ctx.Err() != nil || response == nil {
		return nil, internal()
	}
	payload, err := e.unwrap(response.Result, r)
	if ctx.Err() != nil {
		return nil, internal()
	}
	return payload, err
}

// unwrap reads only the signed, finalized EAR. The unsigned protobuf claims or
// cached Rust result cannot stand in for a missing/error/finalization response.
func (e *Engine) unwrap(signed []byte, r *admittedRequest) ([]byte, error) {
	if len(signed) > 2*maxBridgeReply {
		return nil, internal()
	}
	alg, key, err := e.signer.GetEARSigningPublicKey()
	if err != nil {
		return nil, internal()
	}
	var result ear.AttestationResult
	if err := result.Verify(signed, alg, key); err != nil {
		return nil, internal()
	}
	expectedNonce := base64.URLEncoding.EncodeToString(r.env.Instance.Bytes())
	if result.Nonce == nil || *result.Nonce != expectedNonce || len(result.Submods) != 1 {
		return nil, internal()
	}
	submod := result.Submods[schemeName]
	if submod == nil || submod.VeraisonAnnotatedEvidence == nil {
		return nil, internal()
	}
	claims := *submod.VeraisonAnnotatedEvidence
	if claims[associationClaim] != r.id || claims[digestClaim] != r.digest {
		return nil, internal()
	}
	encoded, ok := claims[payloadClaim].(string)
	if !ok || len(encoded) > maxBridgeReply {
		return nil, internal()
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, internal()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.result == nil || !bytes.Equal(payload, r.result) {
		return nil, internal()
	}
	return payload, nil
}
