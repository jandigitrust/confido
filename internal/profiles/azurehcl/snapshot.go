package azurehcl

// The Azure HCL adapter authenticates a bounded enrolled-PCR snapshot. It owns
// format/transcript joins only; maintained libraries own SNP and TPM crypto.
import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/ima"

	"math/big"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/validate"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
	tpb "github.com/google/go-tpm-tools/proto/tpm"
	"github.com/google/go-tpm-tools/quote"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/veraison/corim/comid"
	"github.com/veraison/ear"
	"github.com/veraison/ratsd-token/tokens"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/scheme/common"
	"github.com/veraison/services/scheme/sevsnp"
	"github.com/veraison/services/vts/appraisal"
)

const SnapshotContext = "attested-snapshot/1"
const SnapshotProfile = "azure-hcl-rsa-sha256-enrolled-pcr10/1"
const SnapshotModel = "snapshot-baseline/1"
const MeasuredContext = "attested-snapshot/2"
const MeasuredProfile = "azure-hcl-rsa-sha256-boot-ima/2"
const MeasuredModel = "snapshot-baseline/2"
const StrictContext = "attested-snapshot/3"
const StrictProfile = "azure-hcl-rsa-sha256-ima-replay-vcek/3"
const StrictModel = "snapshot-baseline/3"
const PlatformContext = "attested-snapshot/4"
const PlatformProfile = "azure-hcl-rsa-sha256-ima-replay-tcb/4"
const PlatformModel = "snapshot-baseline/4"
const SnapshotMediaType = "application/vnd.confido.attested-snapshot-v1+json"
const EnvironmentOID = "1.3.6.1.4.1.57264.1.19.1"

type SnapshotEvidence struct {
	Profile      string      `json:"profile"`
	HCL          []byte      `json:"hcl"`
	Certificates []byte      `json:"certificates"` // original AMD certificate table
	Certificate  []byte      `json:"certificate_der"`
	Message      []byte      `json:"quote_message"`
	Signature    []byte      `json:"quote_signature"` // RSASSA bytes, not TPMT_SIGNATURE
	PCRs         [][]byte    `json:"sha256_pcrs"`     // contiguous indices 0..N-1, 11..24
	IMA          []ima.Entry `json:"ima"`
}
type snapshotScheme struct {
	handler.ISchemeHandler
	measured bool
	strict   bool
	platform bool
	raw      []byte
	evidence SnapshotEvidence
	tsm      []byte
	report   []byte
	ak       *rsa.PublicKey
	nonce    []byte
	facts    *snapshotFacts
}

// New creates one handler for one request. VTS owns the appraisal sequence.
func New(context string, base handler.ISchemeHandler, raw, nonce []byte) *snapshotScheme {
	strict := context == StrictContext || context == PlatformContext
	return &snapshotScheme{ISchemeHandler: base, raw: raw, nonce: nonce, measured: context == MeasuredContext || strict, strict: strict, platform: context == PlatformContext}
}
func badSnapshot() error { return handler.BadEvidence("invalid attested snapshot") }

// The composite input is not a TSM report. Advertise its own private VTS media
// type; only the explicitly constructed SNP child uses the stock TSM type.
func (s *snapshotScheme) GetSupportedMediaTypes() map[string][]string {
	return map[string][]string{"verification": {SnapshotMediaType}, "provisioning": s.GetSupportedProvisioningMediaTypes()}
}
func (*snapshotScheme) GetSupportedVerificationMediaTypes() []string {
	return []string{SnapshotMediaType}
}
func (s *snapshotScheme) prepare() error {
	profile := SnapshotProfile
	if s.measured {
		profile = MeasuredProfile
	}
	if s.strict {
		profile = StrictProfile
	}
	if s.platform {
		profile = PlatformProfile
	}
	if contracts.Decode(s.raw, &s.evidence) != nil || s.evidence.Profile != profile {
		return badSnapshot()
	}
	b := s.evidence.HCL
	if len(b) < 1236 || len(b) > 65536 || binary.LittleEndian.Uint32(b[1224:]) != 2 || binary.LittleEndian.Uint32(b[1228:]) != 1 {
		return badSnapshot()
	}
	n := uint64(binary.LittleEndian.Uint32(b[1232:]))
	if n > uint64(len(b)-1236) {
		return badSnapshot()
	}
	padding := b[1236+n:]
	if len(padding) != 0 && (!s.measured || len(bytes.Trim(padding, "\x00")) != 0) {
		return badSnapshot()
	}
	s.report = bytes.Clone(b[32:1216])
	commitment := sha256.Sum256(b[1236 : 1236+n])
	if !bytes.Equal(s.report[80:112], commitment[:]) || !bytes.Equal(s.report[112:144], make([]byte, 32)) {
		return badSnapshot()
	}
	var runtime struct {
		Keys []struct{ Kid, Kty, N, E string } `json:"keys"`
	}
	if json.Unmarshal(b[1236:1236+n], &runtime) != nil || len(runtime.Keys) > 16 {
		return badSnapshot()
	}
	for _, key := range runtime.Keys {
		if key.Kid == "HCLAkPub" {
			if s.ak != nil || key.Kty != "RSA" {
				return badSnapshot()
			}
			modulus, err := base64.RawURLEncoding.DecodeString(key.N)
			if err != nil || len(modulus) < 256 || len(modulus) > 512 || modulus[0]&128 == 0 {
				return badSnapshot()
			}
			exponent, err := base64.RawURLEncoding.DecodeString(key.E)
			if err != nil || len(exponent) == 0 || len(exponent) > 4 || exponent[0] == 0 {
				return badSnapshot()
			}
			e := new(big.Int).SetBytes(exponent).Uint64()
			if e != 65537 {
				return badSnapshot()
			}
			s.ak = &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(e)}
		}
	}
	if s.ak == nil {
		return badSnapshot()
	}
	raw, err := (&tokens.TSMReport{Provider: "sev_guest", OutBlob: s.report, AuxBlob: s.evidence.Certificates}).ToJSON()
	if err != nil {
		return badSnapshot()
	}
	s.tsm = raw
	return nil
}
func (s *snapshotScheme) child(e *appraisal.Evidence) *appraisal.Evidence {
	child := *e
	child.Data = s.tsm
	child.MediaType = sevsnp.EvidenceMediaTypeTSMJson
	return &child
}
func (s *snapshotScheme) GetTrustAnchorIDs(e *appraisal.Evidence) (ids []*comid.Environment, err error) {
	defer func() {
		if recover() != nil {
			ids = nil
			err = badSnapshot()
		}
	}()
	if err = s.prepare(); err != nil {
		return nil, err
	}
	return s.ISchemeHandler.GetTrustAnchorIDs(s.child(e))
}
func (s *snapshotScheme) ExtractClaims(e *appraisal.Evidence, a []*comid.KeyTriple) (map[string]any, error) {
	return s.ISchemeHandler.ExtractClaims(s.child(e), a)
}

// VTS resolves both environments through its ordinary exact reference query.
func (s *snapshotScheme) GetReferenceValueIDs(anchors []*comid.KeyTriple, claims map[string]any) ([]*comid.Environment, error) {
	ids, err := s.ISchemeHandler.GetReferenceValueIDs(anchors, claims)
	if err != nil {
		return nil, err
	}
	if len(ids) != 1 || ids[0] == nil || ids[0].Instance == nil || ClassOID(*ids[0]) != platformOID {
		return nil, badSnapshot()
	}
	return append(ids, &comid.Environment{Class: comid.NewClassOID(EnvironmentOID), Instance: ids[0].Instance}), nil
}

type snapshotFacts struct {
	Verified         bool              `json:"verified"`
	SnapshotVerified bool              `json:"snapshot_verified"`
	ReferenceMatch   bool              `json:"snapshot_reference_match"`
	GuestSVN         uint32            `json:"guest_svn"`
	VMPL             uint32            `json:"vmpl"`
	Debug            bool              `json:"debug"`
	Migration        bool              `json:"migration"`
	Profile          string            `json:"profile"`
	Subject          string            `json:"subject_sha256"`
	Certificate      string            `json:"certificate_sha256"`
	Log              string            `json:"snapshot_sha256"`
	Expectation      string            `json:"expectation_sha256"`
	Coverage         string            `json:"coverage"`
	Measurement      *ima.Comparison   `json:"measurement,omitempty"`
	Replay           *ima.ReplayResult `json:"replay,omitempty"`
	Correspondence   bool              `json:"vcek_correspondence,omitempty"`
	Platform         *platformFacts    `json:"platform,omitempty"`
}

func (s *snapshotScheme) ValidateEvidenceIntegrity(e *appraisal.Evidence, a []*comid.KeyTriple, _ []*comid.ValueTriple) error {
	// HCL has a metadata commitment, not the caller nonce used by the stock
	// standalone scheme. Use its maintained verification dependency explicitly.
	key, err := common.ExtractOneVerifKey(a)
	if err != nil {
		return contracts.Fail("internal")
	}
	ark, err := trust.ParseCert([]byte(key.String()))
	if err != nil {
		return contracts.Fail("internal")
	}
	var table abi.CertTable
	if table.Unmarshal(s.evidence.Certificates) != nil {
		return badSnapshot()
	}
	chain := table.Proto()
	supplied, err := trust.ParseCert(chain.ArkCert)
	if err != nil || !bytes.Equal(supplied.Raw, ark.Raw) {
		return badSnapshot()
	}
	ask, err := trust.ParseCert(chain.AskCert)
	if err != nil {
		return badSnapshot()
	}
	now := time.Now()
	// The admitted ARK authorizes the supplied ASK. Do not trust an evidence ASK
	// merely because it can validate its own VCEK. Verify the path first.
	pool := x509.NewCertPool()
	pool.AddCert(ark)
	if _, err = ask.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return badSnapshot()
	}
	report, err := abi.ReportToProto(s.report)
	if err != nil || (report.Version != 2 && !(s.measured && report.Version == 5)) || report.SignerInfo != 0 {
		return badSnapshot()
	}
	root := &trust.AMDRootCerts{ProductLine: "Milan", ProductCerts: &trust.ProductCerts{Ark: ark, Ask: ask}}
	// v2 has no authenticated CPUID; selected product is established by the
	// admitted certificate subject and VCEK product validation, never by the AK.
	var product string
	switch ark.Subject.CommonName {
	case "ARK-Milan":
		product = "Milan"
	case "ARK-Genoa":
		product = "Genoa"
	default:
		return badSnapshot()
	}
	root.ProductLine = product
	attestation := &spb.Attestation{Report: report, CertificateChain: chain}
	if verify.SnpAttestation(attestation, &verify.Options{Now: now, DisableCertFetching: true, CheckRevocations: false, TrustedRoots: map[string][]*trust.AMDRootCerts{product: {root}}}) != nil {
		return badSnapshot()
	}
	// SnpAttestation uses a protobuf projection internally. Also authenticate
	// the ORIGINAL signed byte region, including reserved bytes, with the same
	// chain-validated VCEK. No local signature algorithm is implemented here.
	vcek, err := trust.ParseCert(chain.VcekCert)
	if err != nil || verify.SnpReportSignature(s.report, vcek) != nil {
		return badSnapshot()
	}
	if s.strict {
		ext, err := kds.VcekCertificateExtensions(vcek)
		if err != nil || ext.StructVersion != 0 || kds.ProductLineOfProductName(ext.ProductName) != product || bytes.Equal(report.ChipId, make([]byte, abi.ChipIDSize)) {
			return badSnapshot()
		}
		zero := 0
		// /4 keeps certificate/HWID/TCB correspondence and monotonic update
		// relationships mandatory. OPA evaluates its explicit committed-only
		// or provisional policy; /3 retains its historical equality requirement.
		opts := &validate.Options{GuestPolicy: abi.SnpPolicy{SMT: true}, VMPL: &zero, PermitProvisionalFirmware: s.platform}
		if validate.SnpAttestation(attestation, opts) != nil {
			return badSnapshot()
		}
	}
	if len(s.nonce) != 32 || len(s.evidence.Message) > 4096 || len(s.evidence.Signature) > 512 || len(s.evidence.PCRs) < 11 || len(s.evidence.PCRs) > 24 {
		return badSnapshot()
	}
	if _, err = x509.ParseCertificate(s.evidence.Certificate); err != nil {
		return badSnapshot()
	}
	logBytes, err := ima.Canonical(s.evidence.IMA, s.measured)
	if err != nil {
		return badSnapshot()
	}
	logHash := sha256.Sum256(logBytes)
	transcript := append(bytes.Clone(s.nonce), s.evidence.Certificate...)
	transcript = append(transcript, logHash[:]...)
	challenge := sha256.Sum256(transcript)
	pcrs := map[uint32][]byte{}
	for i, pcr := range s.evidence.PCRs {
		if len(pcr) != 32 {
			return badSnapshot()
		}
		pcrs[uint32(i)] = pcr
	}
	decoded, err := tpm2.DecodeAttestationData(s.evidence.Message)
	if err != nil {
		return badSnapshot()
	}
	canonical, err := decoded.Encode()
	if err != nil || !bytes.Equal(canonical, s.evidence.Message) {
		return badSnapshot()
	}
	// Only unsigned envelope adaptation: original TPMS_ATTEST bytes are preserved.
	sig, err := (&tpm2.Signature{Alg: tpm2.AlgRSASSA, RSA: &tpm2.SignatureRSA{HashAlg: tpm2.AlgSHA256, Signature: s.evidence.Signature}}).Encode()
	if err != nil {
		return badSnapshot()
	}
	if quote.Verify(&tpb.Quote{Quote: s.evidence.Message, RawSig: sig, Pcrs: &tpb.PCRs{Hash: tpb.HashAlgo_SHA256, Pcrs: pcrs}}, s.ak, challenge[:]) != nil {
		return badSnapshot()
	}
	policy, err := abi.ParseSnpPolicy(report.Policy)
	if err != nil {
		return badSnapshot()
	}
	spki, err := x509.MarshalPKIXPublicKey(s.ak)
	if err != nil {
		return contracts.Fail("internal")
	}
	s.facts = &snapshotFacts{Verified: true, SnapshotVerified: true, GuestSVN: report.GuestSvn, VMPL: report.Vmpl, Debug: policy.Debug, Migration: policy.MigrateMA, Profile: s.evidence.Profile, Subject: contracts.Digest(spki), Certificate: contracts.Digest(s.evidence.Certificate), Log: contracts.Digest(logBytes), Expectation: contracts.Digest(s.nonce), Coverage: "enrolled-pcr10+exact-ima-snapshot; no replay; no TLS ownership"}
	if s.measured {
		s.facts.Coverage = "enrolled PCR10, SHA256 PCR0..9 boot aggregate and exact ordered IMA baseline"
	}
	if s.strict {
		replay := ima.Replay(s.evidence.IMA, pcrs[10])
		s.facts.Replay = &replay
		s.facts.Correspondence = true
		s.facts.Coverage = "boot aggregate, exact manifest, enrolled PCR10, content replay and authenticated VCEK correspondence"
	}
	if s.platform {
		// The original SNP bytes and TPM quote have both been authenticated.
		// No peer-supplied policy or unauthenticated facts reach OPA.
		s.facts.Platform = authenticatedPlatform(report)
	}
	return nil
}

func (s *snapshotScheme) AppraiseClaims(claims map[string]any, refs []*comid.ValueTriple) (*ear.AttestationResult, error) {
	if s.facts == nil {
		return nil, contracts.Fail("internal")
	}
	var platform []*comid.ValueTriple
	var snapshot *comid.ValueTriple
	for _, ref := range refs {
		switch ClassOID(ref.Environment) {
		case platformOID:
			platform = append(platform, ref)
		case EnvironmentOID:
			if snapshot != nil {
				return nil, contracts.Fail("internal")
			}
			snapshot = ref
		default:
			return nil, contracts.Fail("internal")
		}
	}
	if s.measured {
		s.facts.Measurement = &ima.Comparison{Boot: "missing_reference", Observed: len(s.evidence.IMA)}
	}
	if snapshot != nil {
		ref, err := readSnapshotReference(snapshot, s.measured)
		if err != nil {
			return nil, contracts.Fail("internal")
		}
		s.facts.ReferenceMatch = bytes.Equal(ref.pcr, s.evidence.PCRs[10]) && hex.EncodeToString(ref.log) == s.facts.Log
		if s.measured {
			match := ima.Compare(ref.manifest, s.evidence.IMA, s.evidence.PCRs)
			s.facts.Measurement = &match
		}
	}
	result, err := s.ISchemeHandler.AppraiseClaims(claims, platform)
	if err != nil {
		return nil, err
	}
	facts, err := common.ToMapViaJSON(s.facts)
	if err != nil {
		return nil, contracts.Fail("internal")
	}
	claims["confido_authenticated_v1"] = facts
	return result, nil
}
