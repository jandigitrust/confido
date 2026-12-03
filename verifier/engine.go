package verifier

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/material"
	fixedpolicy "github.com/jandigitrust/confido/internal/policy"
	"github.com/jandigitrust/confido/internal/profiles/azurehcl"
	"log/slog"
	"maps"
	"sync"
	"time"

	"github.com/google/uuid"
	embedded "github.com/jandigitrust/confido/internal/veraison"
	"github.com/spf13/viper"

	"github.com/veraison/ear"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/kvstore"
	"github.com/veraison/services/plugin"
	"github.com/veraison/services/policy"
	"github.com/veraison/services/proto"
	"github.com/veraison/services/scheme/sevsnp"
	store "github.com/veraison/services/store-plugin/corim-store"
	"github.com/veraison/services/vts/earsigner"
	"github.com/veraison/services/vts/policymanager"
	"go.uber.org/zap"
)

// Engine owns immutable admitted material and model, and drains work on Close.
// Stores and policy selections are independently initialized per engine.
type Engine struct {
	slots          chan struct{}
	timeout        time.Duration
	diagnostics    *slog.Logger
	mu             sync.RWMutex
	closed         bool
	signer         earsigner.IEarSigner
	material       *store.Store
	endorsements   handler.IEndorsementStore
	policies       *policymanager.PolicyManager
	materialSHA256 string
	modelSHA256    string
	context        string
	modelID        string
	requestVersion int
}

// New admits only independently approved unsigned CoRIM. Signed third-party
// manifests are rejected: parsing or insertion does not authenticate a publisher.
func New(signer earsigner.IEarSigner, raw []byte) (*Engine, error) {
	return NewWithOptions(signer, raw, Options{Concurrency: DefaultConcurrency, Timeout: 30 * time.Second})
}

// Options are fixed at construction. Diagnostics receive only error categories.
const DefaultConcurrency = 16

type Options struct {
	Concurrency int
	Timeout     time.Duration
	Diagnostics *slog.Logger
}

func NewWithOptions(signer earsigner.IEarSigner, raw []byte, options Options) (*Engine, error) {
	if !loggingReady.Load() {
		return nil, fail("not_initialized")
	}
	if options.Concurrency < 1 || options.Concurrency > 256 || options.Timeout <= 0 || options.Timeout > 2*time.Minute {
		return nil, fail("invalid_configuration")
	}
	// Decode the wire superset; selected-context checks below reject platform
	// parameters for older admissions. Public legacy Go structs stay unchanged.
	var cfg PlatformConfiguration
	if err := contracts.Decode(raw, &cfg); err != nil {
		if len(raw) > MaxBundle {
			return nil, err
		}
		return nil, fail("invalid_configuration")
	}
	selected, err := contracts.Select(cfg.SchemaVersion, cfg.Model.ID, cfg.RequiredProviders)
	if err != nil {
		return nil, err
	}
	if cfg.Model.MinimumGuestSVN == nil {
		return nil, fail("invalid_configuration")
	}
	if (selected.Context == PlatformContext && !cfg.Model.Platform.Valid()) ||
		(selected.Context != PlatformContext && cfg.Model.Platform != nil) {
		return nil, fail("invalid_policy")
	}
	selectedContext, selectedVersion := selected.Context, selected.RequestVersion
	if err := material.Validate(cfg.CoRIM, selectedContext); err != nil {
		return nil, err
	}
	if signer == nil {
		return nil, internal()
	}
	alg, key, err := signer.GetEARSigningPublicKey()
	if err != nil {
		return nil, internal()
	}
	probe := ear.NewAttestationResult("SEVSNP", "confido-native-v3", "Confido")
	signed, err := signer.Sign(*probe)
	if err != nil || probe.Verify(signed, alg, key) != nil {
		return nil, internal()
	}
	st := store.NewStore()
	params := plugin.NewParameters().SetString("dbms", "sqlite").SetString("dsn", "file:confido-"+uuid.NewString()+"?mode=memory&cache=shared")
	if err := st.Init(params); err != nil {
		return nil, internal()
	}
	if err := st.Store.Init(); err != nil {
		st.Fini()
		return nil, internal()
	}
	if err := st.AddCorimBytes(cfg.CoRIM, material.Namespace, true); err != nil {
		st.Fini()
		return nil, fail("invalid_material")
	}
	logger := zap.NewNop().Sugar()
	memory := &kvstore.Memory{}
	if err := memory.Init(viper.New(), logger); err != nil {
		st.Fini()
		return nil, internal()
	}
	ps := &policy.Store{KVStore: memory, Logger: logger}
	pm, err := policymanager.New(viper.New(), ps, logger)
	if err != nil {
		st.Fini()
		return nil, internal()
	}
	rules, err := fixedpolicy.Render(selected.PolicyModule, fixedpolicy.Parameters{MinimumGuestSVN: *cfg.Model.MinimumGuestSVN, Platform: cfg.Model.Platform})
	if err != nil {
		st.Fini()
		return nil, internal()
	}
	if err := pm.Agent.Validate(context.Background(), rules); err != nil {
		st.Fini()
		return nil, internal()
	}
	pol, err := ps.Add(policy.PolicyKey{TenantId: material.Tenant, Scheme: material.Scheme, Name: "opa"}, cfg.Model.ID, "opa", rules)
	if err != nil {
		st.Fini()
		return nil, internal()
	}
	if err := ps.Activate(pol.StoreKey, pol.UUID); err != nil {
		st.Fini()
		return nil, internal()
	}
	endorsements, err := embedded.Store(st)
	if err != nil {
		st.Fini()
		return nil, internal()
	}
	return &Engine{slots: make(chan struct{}, options.Concurrency), timeout: options.Timeout, diagnostics: options.Diagnostics, endorsements: endorsements, signer: signer, material: st, policies: pm, materialSHA256: contracts.Digest(cfg.CoRIM), modelSHA256: contracts.Digest([]byte(rules)), context: selectedContext, modelID: cfg.Model.ID, requestVersion: selectedVersion}, nil
}

// Close drains current invocations and releases the independently owned store.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	return e.material.Fini()
}

// associationSigner adds only diagnostic provenance and context, for positive
// and handled-negative outcomes alike. VTS remains the sole verdict/finalizer.
type associationSigner struct {
	earsigner.IEarSigner
	association map[string]any
	key         string
}

func (s associationSigner) Sign(result ear.AttestationResult) ([]byte, error) {
	for _, app := range result.Submods {
		if app.VeraisonAnnotatedEvidence == nil {
			m := map[string]any{}
			app.VeraisonAnnotatedEvidence = &m
		}
		// Keep the expected association independent of objects handed to the
		// signer, so an accidental in-place mutation is detected after signing.
		(*app.VeraisonAnnotatedEvidence)[s.key] = maps.Clone(s.association)
	}
	return s.IEarSigner.Sign(result)
}

// Verify returns the original signed EAR, never a legacy payload projection.
func (e *Engine) Verify(ctx context.Context, raw []byte) (output []byte, err error) {
	callerCtx := ctx
	defer func() {
		if recover() != nil {
			output = nil
			err = internal()
		}
		if why := callerCtx.Err(); why != nil {
			output = nil
			if errors.Is(why, context.DeadlineExceeded) {
				err = fail("deadline")
			} else {
				err = fail("cancelled")
			}
		}
		if err != nil && e.diagnostics != nil {
			kind := "internal"
			var failure *Failure
			if errors.As(err, &failure) {
				kind = failure.Kind
			}
			e.diagnostics.Warn("appraisal invocation failed", "kind", kind)
		}
	}()
	if !e.mu.TryRLock() {
		return nil, fail("closed")
	}
	defer e.mu.RUnlock()
	if e.closed {
		return nil, fail("closed")
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	defer func() {
		if why := ctx.Err(); why != nil {
			output = nil
			if errors.Is(why, context.DeadlineExceeded) {
				err = fail("deadline")
			} else {
				err = fail("cancelled")
			}
		}
	}()
	if ctx.Err() != nil {
		return nil, internal()
	}
	select {
	case e.slots <- struct{}{}:
		defer func() { <-e.slots }()
	default:
		return nil, fail("capacity")
	}
	if len(raw) > MaxBundle {
		return nil, fail("resource_limit")
	}
	raw = bytes.Clone(raw)
	var request Request
	if err := contracts.Decode(raw, &request); err != nil {
		return nil, err
	}
	if request.SchemaVersion != e.requestVersion {
		return nil, fail("unsupported_version")
	}
	if request.Context != e.context {
		return nil, fail("unsupported_profile")
	}
	nonceSize := 64
	if e.requestVersion == 4 {
		nonceSize = 32
	}
	if len(request.Nonce) != nonceSize || len(request.Evidence) == 0 {
		return nil, fail("invalid_context")
	}
	if request.MaterialSHA256 != e.materialSHA256 || request.ModelSHA256 != e.modelSHA256 {
		return nil, fail("invalid_policy")
	}
	// Stock PolicyManager deliberately permits absence. This native context does
	// not: require the exact admitted active policy before starting appraisal.
	pol, err := e.policies.Store.GetActive(policy.PolicyKey{TenantId: material.Tenant, Scheme: material.Scheme, Name: "opa"})
	if err != nil || pol == nil || contracts.Digest([]byte(pol.Rules)) != e.modelSHA256 {
		return nil, internal()
	}
	if ctx.Err() != nil {
		return nil, internal()
	}
	base := handler.MustNewSchemeImplementationWrapper(sevsnp.Descriptor, sevsnp.NewImplementation())
	var scheme handler.ISchemeHandler = &scopedScheme{ISchemeHandler: base, data: request.Evidence}
	if e.requestVersion == 4 {
		scheme = azurehcl.New(e.context, base, request.Evidence, request.Nonce)
	}
	association := map[string]any{"context": e.context, "request_sha256": contracts.Digest(raw), "evidence_sha256": contracts.Digest(request.Evidence), "material_sha256": e.materialSHA256, "model_sha256": e.modelSHA256}
	if e.requestVersion == 4 {
		association["profile"] = SnapshotProfile
		association["coverage"] = "SNP-v2/HCL/RSA-SHA256; enrolled PCR10 and exact IMA snapshot; no replay or TLS ownership"
		association["assumptions"] = "operator-approved platform/HCL metadata creator and CoRIM authority; no AK hardware creation/residency proof; no VCEK HWID/TCB correspondence; no revocation; current verifier clock; caller nonce reuse/attempt control; no log completeness or fresh underlying SNP assertion"
	}
	if e.context == MeasuredContext {
		association["profile"] = MeasuredProfile
		association["coverage"] = "SNP-v2/v5, HCL, RSA-SHA256 quote, enrolled PCR10, Linux SHA256 boot aggregate and exact ordered IMA baseline"
	}
	if e.context == StrictContext || e.context == PlatformContext {
		association["profile"] = StrictProfile
		association["coverage"] = "enrolled PCR10, SHA256 boot aggregate, ordered manifest, Linux ima-ng replay and VCEK HWID/reported TCB correspondence"
		association["assumptions"] = "JAN wire-v1 on x86 Linux; cold-boot zero PCR10; operator-approved HCL creator and CoRIM; no revocation, protected AK or workload TLS proof; current verifier clock; caller challenge window; measurement policy and collector visibility bound coverage"
	}
	if e.context == PlatformContext {
		association["profile"] = PlatformProfile
		association["coverage"] = "strict snapshot replay and VCEK correspondence with independently admitted TCB, update and mitigation policy"
	}
	associationKey := fmt.Sprintf("confido-native-v%d", e.requestVersion)
	signer := associationSigner{e.signer, association, associationKey}
	vts := embedded.Appraiser(scheme, e.endorsements, e.policies, signer)
	mediaType := sevsnp.EvidenceMediaTypeTSMJson
	if e.requestVersion == 4 {
		mediaType = azurehcl.SnapshotMediaType
	}
	response, err := vts.GetAttestation(ctx, &proto.AttestationToken{TenantId: material.Tenant, Data: request.Evidence, MediaType: mediaType, Nonce: request.Nonce})
	if err != nil || response == nil || ctx.Err() != nil {
		return nil, internal()
	}
	alg, key, err := e.signer.GetEARSigningPublicKey()
	if err != nil {
		return nil, internal()
	}
	var result ear.AttestationResult
	if result.Verify(response.Result, alg, key) != nil {
		return nil, internal()
	}
	if result.Nonce == nil || *result.Nonce != base64.URLEncoding.EncodeToString(request.Nonce) {
		return nil, internal()
	}
	if len(result.Submods) != 1 || result.Submods["SEVSNP"] == nil {
		return nil, internal()
	}
	for _, app := range result.Submods {
		if app.VeraisonAnnotatedEvidence == nil {
			return nil, internal()
		}
		got, _ := json.Marshal((*app.VeraisonAnnotatedEvidence)[associationKey])
		want, _ := json.Marshal(association)
		if !bytes.Equal(got, want) {
			return nil, internal()
		}
	}
	if ctx.Err() != nil {
		return nil, internal()
	}
	return response.Result, nil
}

// Selection returns immutable admitted selection metadata for an independent caller.
func (e *Engine) Selection() map[string]any {
	selection := map[string]any{"context": e.context, "material_sha256": e.materialSHA256, "model_sha256": e.modelSHA256, "model_id": e.modelID}
	if e.requestVersion == 4 {
		selection["request_version"] = 4
	}
	return selection
}

func (e *Engine) RequestVersion() int { return e.requestVersion }
