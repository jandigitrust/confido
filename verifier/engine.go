package verifier

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"strings"
	"sync"

	"github.com/google/uuid"
	embedded "github.com/jandigitrust/confido/internal/veraison"
	"github.com/spf13/viper"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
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
	"github.com/veraison/services/vts/trustedservices"
	"go.uber.org/zap"
)

// Engine owns immutable admitted material and model, and drains work on Close.
// Stores and policy selections are independently initialized per engine.
type Engine struct {
	diagnostics    *slog.Logger
	mu             sync.RWMutex
	closed         bool
	signer         earsigner.IEarSigner
	material       *store.Store
	policies       *policymanager.PolicyManager
	materialSHA256 string
	modelSHA256    string
	context        string
	modelID        string
	requestVersion int
}

func modelRules(min uint32) string {
	return fmt.Sprintf(`package policy
configuration = APPROVED_CONFIG {
 evidence.confido_authenticated_v1.verified == true
 evidence.confido_authenticated_v1.guest_svn >= %d
 evidence.confido_authenticated_v1.vmpl == 0
 evidence.confido_authenticated_v1.debug == false
 evidence.confido_authenticated_v1.migration == false
} else = UNSUPPORTABLE_CONFIG
added_claims = {"model": "snp-baseline/1", "minimum_guest_svn": %d}
`, min, min)
}

// New admits only independently approved unsigned CoRIM. Signed third-party
// manifests are rejected: parsing or insertion does not authenticate a publisher.
func New(signer earsigner.IEarSigner, raw []byte) (*Engine, error) {
	return NewWithLogger(signer, raw, nil)
}

// NewWithLogger admits an engine with an application-owned category-only logger.
// QuietUpstreamLogging must complete before any engine can be created.
func NewWithLogger(signer earsigner.IEarSigner, raw []byte, diagnostics *slog.Logger) (*Engine, error) {
	if !loggingReady.Load() {
		return nil, fail("not_initialized")
	}

	var cfg Configuration
	if err := decode(raw, &cfg); err != nil {
		return nil, err
	}
	snapshot := cfg.SchemaVersion == 2 && cfg.Model.ID == SnapshotModel
	strict := cfg.SchemaVersion == 4 && cfg.Model.ID == StrictModel
	measured := strict || cfg.SchemaVersion == 3 && cfg.Model.ID == MeasuredModel
	if (!snapshot && !measured && (cfg.SchemaVersion != 1 || cfg.Model.ID != ModelID)) || cfg.Model.MinimumGuestSVN == nil || len(cfg.CoRIM) == 0 {
		return nil, fail("invalid_policy")
	}
	// This invokes the SNP profile's registered CoMID triple validators;
	// SchemeImplementationWrapper.ValidateCorim is a no-op for this scheme.
	rim, err := corim.UnmarshalAndValidateUnsignedCorimFromCBOR(cfg.CoRIM)
	if err != nil {
		return nil, fail("invalid_policy")
	}
	if rim.Profile == nil || rim.Profile.String() != sevsnp.ProfileString {
		return nil, fail("invalid_policy")
	}
	anchors, references := 0, 0
	snapshotSubjects := map[string]bool{}
	for _, tag := range rim.Tags {
		if tag.Number != corim.ComidTag {
			return nil, fail("invalid_policy")
		}
		var cm comid.Comid
		if cm.FromCBOR(tag.Content) != nil {
			return nil, fail("invalid_policy")
		}
		if cm.Triples.AttestVerifKeys != nil {
			anchors += len(*cm.Triples.AttestVerifKeys)
		}
		if cm.Triples.ReferenceValues != nil {
			references += len(cm.Triples.ReferenceValues.Values)
			for _, ref := range cm.Triples.ReferenceValues.Values {
				oid := ""
				if ref.Environment.Class != nil && ref.Environment.Class.ClassID != nil {
					oid, _ = ref.Environment.Class.ClassID.GetOID()
				}
				if (snapshot || measured) && oid == snapshotOID {
					instance := ref.Environment.Instance
					if instance == nil || instance.Type() != comid.BytesType || len(instance.Bytes()) != 48 {
						return nil, fail("invalid_policy")
					}
					subject := string(instance.Bytes())
					if snapshotSubjects[subject] {
						return nil, fail("invalid_policy")
					}
					snapshotSubjects[subject] = true
				}
				if measured && oid != "1.3.6.1.4.1.3704.3.1" && oid != snapshotOID {
					return nil, fail("invalid_policy")
				}
				floors := 0

				launchMeasurement := false
				for _, measurement := range ref.Measurements.Values {
					if measurement.Key != nil {
						key, err := measurement.Key.GetKeyUint()
						if measured && oid != "" && oid != snapshotOID && err == nil && key == 647 {
							if measurement.Val.SVN == nil {
								return nil, fail("invalid_policy")
							}
							switch measurement.Val.SVN.Value.(type) {
							case *comid.TaggedSVN, *comid.TaggedMinSVN:
							default:
								return nil, fail("invalid_policy")
							}
							floors++
						}
						if err == nil && key == 641 && measurement.Val.Digests != nil && len(*measurement.Val.Digests) > 0 {
							launchMeasurement = true
						}
					}
				}
				if measured && oid != snapshotOID && floors != 1 {
					return nil, fail("invalid_policy")
				}
				if !launchMeasurement {
					return nil, fail("invalid_policy")
				}
			}
		}
	}
	if anchors == 0 || references == 0 || (snapshot || measured) && len(snapshotSubjects) == 0 {
		return nil, fail("invalid_policy")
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
	if err := st.AddCorimBytes(cfg.CoRIM, "native/SEVSNP", true); err != nil {
		st.Fini()
		return nil, fail("invalid_policy")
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
	rules := modelRules(*cfg.Model.MinimumGuestSVN)
	selectedContext, selectedVersion := Context, 3
	if snapshot || measured {
		selectedContext, selectedVersion = SnapshotContext, 4
		rules = strings.Replace(rules, "} else =", " evidence.confido_authenticated_v1.snapshot_verified == true\n evidence.confido_authenticated_v1.snapshot_reference_match == true\n} else =", 1)
		if measured {
			selectedContext = MeasuredContext
			rules = strings.Replace(rules, "} else =", " evidence.confido_authenticated_v1.measurement.boot == \"match\"\n evidence.confido_authenticated_v1.measurement.exact == true\n} else =", 1)
		}
		if strict {
			selectedContext = StrictContext
			rules = strings.Replace(rules, "} else =", " evidence.confido_authenticated_v1.replay.match == true\n evidence.confido_authenticated_v1.vcek_correspondence == true\n} else =", 1)
		}
		rules = strings.ReplaceAll(rules, ModelID, cfg.Model.ID)
	}
	if err := pm.Agent.Validate(context.Background(), rules); err != nil {
		st.Fini()
		return nil, internal()
	}
	pol, err := ps.Add(policy.PolicyKey{TenantId: "native", Scheme: "SEVSNP", Name: "opa"}, cfg.Model.ID, "opa", rules)
	if err != nil {
		st.Fini()
		return nil, internal()
	}
	if err := ps.Activate(pol.StoreKey, pol.UUID); err != nil {
		st.Fini()
		return nil, internal()
	}
	return &Engine{diagnostics: diagnostics, signer: signer, material: st, policies: pm, materialSHA256: digest(cfg.CoRIM), modelSHA256: digest([]byte(rules)), context: selectedContext, modelID: cfg.Model.ID, requestVersion: selectedVersion}, nil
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
	defer func() {
		if recover() != nil {
			output = nil
			err = internal()
		}
		if ctx.Err() != nil {
			output = nil
			err = internal()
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
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return nil, internal()
	}
	if len(raw) > MaxBundle {
		return nil, fail("resource_limit")
	}
	raw = bytes.Clone(raw)
	var request Request
	if err := decode(raw, &request); err != nil {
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
	pol, err := e.policies.Store.GetActive(policy.PolicyKey{TenantId: "native", Scheme: "SEVSNP", Name: "opa"})
	if err != nil || digest([]byte(pol.Rules)) != e.modelSHA256 {
		return nil, internal()
	}
	if ctx.Err() != nil {
		return nil, internal()
	}
	base := handler.MustNewSchemeImplementationWrapper(sevsnp.Descriptor, sevsnp.NewImplementation())
	var scheme handler.ISchemeHandler = &scopedScheme{ISchemeHandler: base, data: request.Evidence}
	if e.requestVersion == 4 {
		scheme = &snapshotScheme{measured: e.context == MeasuredContext || e.context == StrictContext, strict: e.context == StrictContext, ISchemeHandler: base, raw: request.Evidence, nonce: request.Nonce, store: e.material}
	}
	association := map[string]any{"context": e.context, "request_sha256": digest(raw), "evidence_sha256": digest(request.Evidence), "material_sha256": e.materialSHA256, "model_sha256": e.modelSHA256}
	if e.requestVersion == 4 {
		association["profile"] = SnapshotProfile
		association["coverage"] = "SNP-v2/HCL/RSA-SHA256; enrolled PCR10 and exact IMA snapshot; no replay or TLS ownership"
		association["assumptions"] = "operator-approved platform/HCL metadata creator and CoRIM authority; no AK hardware creation/residency proof; no VCEK HWID/TCB correspondence; no revocation; current verifier clock; caller nonce reuse/attempt control; no log completeness or fresh underlying SNP assertion"
	}
	if e.context == MeasuredContext {
		association["profile"] = MeasuredProfile
		association["coverage"] = "SNP-v2/v5, HCL, RSA-SHA256 quote, enrolled PCR10, Linux SHA256 boot aggregate and exact ordered IMA baseline"
	}
	if e.context == StrictContext {
		association["profile"] = StrictProfile
		association["coverage"] = "enrolled PCR10, SHA256 boot aggregate, ordered manifest, Linux ima-ng replay and VCEK HWID/reported TCB correspondence"
		association["assumptions"] = "JAN wire-v1 on x86 Linux; cold-boot zero PCR10; operator-approved HCL creator and CoRIM; no revocation, protected AK or workload TLS proof; current verifier clock; caller challenge window; measurement policy and collector visibility bound coverage"
	}
	associationKey := fmt.Sprintf("confido-native-v%d", e.requestVersion)
	signer := associationSigner{e.signer, association, associationKey}
	vts := trustedservices.NewGRPC(embedded.Registry[handler.ISchemeHandler]{Value: scheme}, embedded.Registry[handler.IEndorsementStorePlugin]{Value: e.material}, e.policies, signer, nil, []string{e.material.GetName()}, zap.NewNop().Sugar()).(*trustedservices.GRPC)
	// Pinned VTS exposes store initialization only through Init, which requires
	// a real dialstring. Its temporary listener is never served.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, internal()
	}
	address := listener.Addr().String()
	_ = listener.Close()
	config := viper.New()
	config.Set("server-addr", address)
	config.Set("listen-addr", address)
	config.Set("tls", false)
	if vts.Init(config) != nil {
		return nil, internal()
	}
	_ = vts.Socket.Close()
	defer vts.Server.Stop()
	mediaType := sevsnp.EvidenceMediaTypeTSMJson
	if e.requestVersion == 4 {
		mediaType = SnapshotMediaType
	}
	response, err := vts.GetAttestation(ctx, &proto.AttestationToken{TenantId: "native", Data: request.Evidence, MediaType: mediaType, Nonce: request.Nonce})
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
