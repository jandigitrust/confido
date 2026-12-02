package veraison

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
const SnapshotMediaType = "application/vnd.confido.attested-snapshot-v1+json"
const snapshotOID = "1.3.6.1.4.1.57264.1.19.1"

// IMAEntry follows Evidence wire-v1 field order for its canonical transcript.
// This profile deliberately bounds strings to printable ASCII (no Unicode drift).
type IMAEntry struct {
	Name         string `json:"name"`
	PCR          uint32 `json:"PCR"`
	TemplateHash string `json:"template_hash"`
	Template     string `json:"ima_template"`
	Algorithm    string `json:"filedata_alg"`
	FileHash     string `json:"filedata_hash"`
	Filename     string `json:"filename_hint"`
}
type SnapshotEvidence struct {
	Profile      string     `json:"profile"`
	HCL          []byte     `json:"hcl"`
	Certificates []byte     `json:"certificates"` // original AMD certificate table
	Certificate  []byte     `json:"certificate_der"`
	Message      []byte     `json:"quote_message"`
	Signature    []byte     `json:"quote_signature"` // RSASSA bytes, not TPMT_SIGNATURE
	PCRs         [][]byte   `json:"sha256_pcrs"`     // contiguous indices 0..N-1, 11..24
	IMA          []IMAEntry `json:"ima"`
}
type snapshotScheme struct {
	handler.ISchemeHandler
	measured bool
	strict   bool
	raw      []byte
	evidence SnapshotEvidence
	tsm      []byte
	report   []byte
	ak       *rsa.PublicKey
	nonce    []byte
	store    handler.IEndorsementStorePlugin
	facts    map[string]any
}

func badSnapshot() error { return handler.BadEvidence("invalid attested snapshot") }

// The composite input is not a TSM report. Advertise its own private VTS media
// type; only the explicitly constructed SNP child uses the stock TSM type.
func (*snapshotScheme) GetSupportedMediaTypes() map[string][]string {
	return map[string][]string{"verification": {SnapshotMediaType}}
}
func (*snapshotScheme) GetSupportedVerificationMediaTypes() []string {
	return []string{SnapshotMediaType}
}
func canonicalIMA(entries []IMAEntry, measured bool) ([]byte, error) {
	if len(entries) == 0 || len(entries) > 4096 {
		return nil, badSnapshot()
	}
	for _, entry := range entries {
		if entry.PCR != 10 || entry.Template != "ima-ng" || entry.Algorithm != "sha256" {
			return nil, badSnapshot()
		}
		for _, value := range []string{entry.Name, entry.TemplateHash, entry.Template, entry.Algorithm, entry.FileHash, entry.Filename} {
			if len(value) > 4096 {
				return nil, badSnapshot()
			}
			for _, c := range []byte(value) {
				if c < 32 || c > 126 {
					return nil, badSnapshot()
				}
			}
		}
		templateSize := 32
		if measured {
			templateSize = 20
		}
		for i, value := range []string{entry.TemplateHash, entry.FileHash} {
			size := 32
			if i == 0 {
				size = templateSize
			}
			decoded, err := hex.DecodeString(value)
			if err != nil || len(decoded) != size {
				return nil, badSnapshot()
			}
		}
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(entries) != nil {
		return nil, badSnapshot()
	}
	return bytes.TrimSuffix(out.Bytes(), []byte{'\n'}), nil
}
func (s *snapshotScheme) prepare() error {
	profile := SnapshotProfile
	if s.measured {
		profile = MeasuredProfile
	}
	if s.strict {
		profile = StrictProfile
	}
	if decode(s.raw, &s.evidence) != nil || s.evidence.Profile != profile {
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
func (s *snapshotScheme) ValidateEvidenceIntegrity(e *appraisal.Evidence, a []*comid.KeyTriple, _ []*comid.ValueTriple) error {
	// HCL has a metadata commitment, not the caller nonce used by the stock
	// standalone scheme. Use its maintained verification dependency explicitly.
	key, err := common.ExtractOneVerifKey(a)
	if err != nil {
		return internal()
	}
	ark, err := trust.ParseCert([]byte(key.String()))
	if err != nil {
		return internal()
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
		opts := &validate.Options{GuestPolicy: abi.SnpPolicy{SMT: true}, VMPL: &zero, PermitProvisionalFirmware: false}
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
	ima, err := canonicalIMA(s.evidence.IMA, s.measured)
	if err != nil {
		return err
	}
	logHash := sha256.Sum256(ima)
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
	// Resolve a genuine CoMID reference environment for this platform launch.
	class := comid.NewClassOID(snapshotOID)
	instance, err := comid.NewBytesInstance(report.Measurement)
	if err != nil {
		return internal()
	}
	refs, err := s.store.GetValueTriples(&comid.Environment{Class: class, Instance: instance}, "native/SEVSNP", true)
	if err != nil && err != handler.ErrNotFound {
		return internal()
	}
	matched := false
	comparison := measurementComparison{Boot: "missing_reference", Observed: len(s.evidence.IMA)}
	if s.measured && len(refs) > 1 {
		return internal()
	}
	for _, ref := range refs {
		pcrOK, logOK := false, false
		for _, m := range ref.Measurements.Values {
			if m.Key == nil || m.Val.Digests == nil {
				continue
			}
			id, _ := m.Key.GetKeyUint()
			for _, d := range *m.Val.Digests {
				if !d.Algorithm.IsInt() || d.Algorithm.Int() != 1 {
					continue
				}
				if id == 10 && bytes.Equal(d.Value, pcrs[10]) {
					pcrOK = true
				}
				if id == 11 && bytes.Equal(d.Value, logHash[:]) {
					logOK = true
				}
			}
		}
		if s.measured {
			comparison = compareMeasurements(ref.Measurements.Values, s.evidence.IMA, s.evidence.PCRs)
		}
		matched = matched || (pcrOK && logOK)
	}
	policy, err := abi.ParseSnpPolicy(report.Policy)
	if err != nil {
		return badSnapshot()
	}
	spki, err := x509.MarshalPKIXPublicKey(s.ak)
	if err != nil {
		return internal()
	}
	s.facts = map[string]any{"verified": true, "snapshot_verified": true, "snapshot_reference_match": matched, "guest_svn": report.GuestSvn, "vmpl": report.Vmpl, "debug": policy.Debug, "migration": policy.MigrateMA, "profile": s.evidence.Profile, "subject_sha256": digest(spki), "certificate_sha256": digest(s.evidence.Certificate), "snapshot_sha256": digest(ima), "expectation_sha256": digest(s.nonce), "coverage": "enrolled-pcr10+exact-ima-snapshot; no replay; no TLS ownership"}
	if s.measured {
		details, err := common.ToMapViaJSON(comparison)
		if err != nil {
			return internal()
		}
		s.facts["measurement"] = details
		s.facts["coverage"] = "enrolled PCR10, SHA256 PCR0..9 boot aggregate and exact ordered IMA baseline"
	}
	if s.strict {
		replay, err := common.ToMapViaJSON(replayIMA(s.evidence.IMA, pcrs[10]))
		if err != nil {
			return internal()
		}
		s.facts["replay"] = replay
		s.facts["vcek_correspondence"] = true
		s.facts["coverage"] = "boot aggregate, exact manifest, enrolled PCR10, content replay and authenticated VCEK correspondence"
	}
	return nil
}
func (s *snapshotScheme) AppraiseClaims(claims map[string]any, refs []*comid.ValueTriple) (*ear.AttestationResult, error) {
	if s.facts == nil {
		return nil, internal()
	}
	result, err := s.ISchemeHandler.AppraiseClaims(claims, refs)
	if err != nil {
		return nil, err
	}
	claims["confido_authenticated_v1"] = s.facts
	return result, nil
}
