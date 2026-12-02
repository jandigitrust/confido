package veraison

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	stest "github.com/google/go-sev-guest/testing"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/ear"
	"github.com/veraison/ratsd-token/tokens"
	"github.com/veraison/services/handler"
	"github.com/veraison/services/scheme/sevsnp"
	"github.com/veraison/services/vts/appraisal"
)

// All keys and platform statements belong to an explicit synthetic trust domain.
// The operator enrolls its ARK through the actual CoRIM path, without bypasses.
func snapshotFixture(t *testing.T) ([]byte, SnapshotEvidence, []byte) {
	t.Helper()
	ak, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("AK")
	}
	metadata := encode(map[string]any{"keys": []any{map[string]any{"kid": "HCLAkPub", "kty": "RSA", "n": base64.RawURLEncoding.EncodeToString(ak.N.Bytes()), "e": "AQAB"}}})
	hash := sha256.Sum256(metadata)
	var reportData [64]byte
	copy(reportData[:], hash[:])
	raw := stest.TestRawReport(reportData)
	binary.LittleEndian.PutUint64(raw[8:], abi.SnpPolicyToBytes(abi.SnpPolicy{}))
	signer, err := stest.DefaultTestOnlyCertChain("Milan-B1", time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal("platform chain")
	}
	r, s, err := signer.Sign(raw[:672])
	if err != nil {
		t.Fatal("platform signature")
	}
	// AMD SNP uses little endian 72-byte signature components.
	for i, v := range r.Bytes() {
		raw[672+len(r.Bytes())-1-i] = v
	}
	for i, v := range s.Bytes() {
		raw[744+len(s.Bytes())-1-i] = v
	}
	hcl := make([]byte, 1236)
	copy(hcl[32:], raw[:])
	binary.LittleEndian.PutUint32(hcl[1224:], 2)
	binary.LittleEndian.PutUint32(hcl[1228:], 1)
	binary.LittleEndian.PutUint32(hcl[1232:], uint32(len(metadata)))
	hcl = append(hcl, metadata...)
	table, err := signer.CertTableBytes()
	if err != nil {
		t.Fatal("table")
	}
	// Reuse an ephemeral test certificate as snapshot data, not a TLS assertion.
	server, _ := tlsHost(t, nil)
	certificate := server.TLS.Certificates[0].Certificate[0]
	ev := SnapshotEvidence{Profile: SnapshotProfile, HCL: hcl, Certificates: table, Certificate: certificate, IMA: []IMAEntry{{Name: "boot_aggregate", PCR: 10, TemplateHash: string(bytes.Repeat([]byte("0"), 64)), Template: "ima-ng", Algorithm: "sha256", FileHash: string(bytes.Repeat([]byte("0"), 64)), Filename: "boot_aggregate"}}}
	for i := 0; i < 11; i++ {
		ev.PCRs = append(ev.PCRs, bytes.Repeat([]byte{byte(i)}, 32))
	}
	nonce := bytes.Repeat([]byte{7}, 32)
	ima, err := canonicalIMA(ev.IMA)
	if err != nil {
		t.Fatal("IMA")
	}
	logHash := sha256.Sum256(ima)
	transcript := append(bytes.Clone(nonce), certificate...)
	transcript = append(transcript, logHash[:]...)
	extra := sha256.Sum256(transcript)
	concat := bytes.Join(ev.PCRs, nil)
	pcrHash := sha256.Sum256(concat)
	att := tpm2.AttestationData{Magic: 0xff544347, Type: tpm2.TagAttestQuote, ExtraData: extra[:], AttestedQuoteInfo: &tpm2.QuoteInfo{PCRSelection: tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}, PCRDigest: pcrHash[:]}}
	ev.Message, err = att.Encode()
	if err != nil {
		t.Fatal("quote encode")
	}
	msgHash := sha256.Sum256(ev.Message)
	ev.Signature, err = rsa.SignPKCS1v15(rand.Reader, ak, crypto.SHA256, msgHash[:])
	if err != nil {
		t.Fatal("quote sign")
	}
	// Baselines are enrolled before tampering, under a separately selected ARK.
	tsm, _ := (&tokens.TSMReport{Provider: "sev_guest", OutBlob: raw[:], AuxBlob: table}).ToJSON()
	base := handler.MustNewSchemeImplementationWrapper(sevsnp.Descriptor, sevsnp.NewImplementation())
	claims, err := base.ExtractClaims(&appraisal.Evidence{Data: tsm, MediaType: sevsnp.EvidenceMediaTypeTSMJson}, nil)
	if err != nil {
		t.Fatal("claims")
	}
	var extracted corim.UnsignedCorim
	if extracted.FromJSON(encode(claims)) != nil {
		t.Fatal("extracted CoRIM")
	}
	iter, _ := extracted.IterRefVals()
	var ref *comid.ValueTriple
	for v := range iter {
		ref = v
	}
	ref.Environment.Instance, _ = comid.NewBytesInstance(raw[144:192])
	var cfg Configuration
	decode(configFixture(t, 0), &cfg)
	var rim corim.UnsignedCorim
	rim.FromCBOR(cfg.CoRIM)
	for i := range rim.Tags {
		var cm comid.Comid
		cm.FromCBOR(rim.Tags[i].Content)
		if cm.Triples.AttestVerifKeys != nil {
			key, _ := comid.NewPKIXBase64Cert(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signer.Ark.Raw})))
			(*cm.Triples.AttestVerifKeys)[0].VerifKeys = comid.CryptoKeys{key}
			(*cm.Triples.AttestVerifKeys)[0].Environment.Class.Vendor = &signer.Ark.Subject.Organization[0]
			(*cm.Triples.AttestVerifKeys)[0].Environment.Class.Model = &signer.Ark.Subject.CommonName
		}
		if cm.Triples.ReferenceValues != nil {
			cm.Triples.ReferenceValues.Values = []comid.ValueTriple{*ref}
			snap := *ref
			snap.Environment.Class = comid.NewClassOID(snapshotOID)
			snap.Measurements.Values = append([]comid.Measurement(nil), ref.Measurements.Values...)
			// Clone a valid digest measurement, assigning explicit snapshot reference keys.
			for _, pair := range []struct {
				key   uint64
				value []byte
			}{{10, ev.PCRs[10]}, {11, logHash[:]}} {
				m := comid.Measurement{}
				m.Key, _ = comid.NewMkeyUint(pair.key)
				d := comid.Digests{*comid.NewDigestIntAlg(1, pair.value)}
				m.Val.Digests = &d
				snap.Measurements.Values = append(snap.Measurements.Values, m)
			}
			cm.Triples.ReferenceValues.Values = append(cm.Triples.ReferenceValues.Values, snap)
		}
		rim.Tags[i].Content, err = cm.ToCBOR()
		if err != nil {
			t.Fatal("CoMID")
		}
	}
	cfg.CoRIM, err = rim.ToCBOR()
	if err != nil {
		t.Fatal("CoRIM")
	}
	cfg.SchemaVersion = 2
	cfg.Model.ID = SnapshotModel
	return encode(cfg), ev, nonce
}
func TestAttestedSnapshot(t *testing.T) {
	cfg, ev, nonce := snapshotFixture(t)
	engine, err := New(testSigner(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	request := Request{4, SnapshotContext, nonce, encode(ev), engine.materialSHA256, engine.modelSHA256}
	result := verifyEAR(t, engine, request)
	if *result.Submods["SEVSNP"].Status != ear.TrustTierAffirming {
		t.Fatal("synthetic snapshot failed")
	}
	_, other, _ := snapshotFixture(t)
	for _, variant := range []string{"hcl", "report_key", "report_signature", "signature", "certificate", "log", "pcr", "nonce", "material", "model"} {
		t.Run(variant, func(t *testing.T) {
			var altered SnapshotEvidence
			json.Unmarshal(encode(ev), &altered)
			r := request
			r.Nonce = bytes.Clone(nonce)
			switch variant {
			case "report_key":
				altered.HCL = bytes.Clone(other.HCL)
			case "report_signature":
				altered.HCL[32+672] ^= 1
			case "hcl":
				altered.HCL[len(altered.HCL)-2] ^= 1
			case "signature":
				altered.Signature[0] ^= 1
			case "certificate":
				altered.Certificate[30] ^= 1
			case "log":
				altered.IMA[0].Filename = "replaced"
			case "pcr":
				altered.PCRs[10][0] ^= 1
			case "nonce":
				r.Nonce[0] ^= 1
			case "material":
				r.MaterialSHA256 = "swapped"
			case "model":
				r.ModelSHA256 = "swapped"
			}
			r.Evidence = encode(altered)
			raw, err := engine.Verify(t.Context(), encode(r))
			if variant == "material" || variant == "model" {
				if err == nil {
					t.Fatal("selection swap")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			alg, pub, _ := engine.signer.GetEARSigningPublicKey()
			var got ear.AttestationResult
			if got.Verify(raw, alg, pub) != nil || *got.Submods["SEVSNP"].Status == ear.TrustTierAffirming {
				t.Fatal("tamper affirmed")
			}
		})
	}
}

func TestSnapshotReferenceAppraisal(t *testing.T) {
	cfg, ev, nonce := snapshotFixture(t)
	var configuration Configuration
	if decode(cfg, &configuration) != nil {
		t.Fatal("configuration")
	}
	var rim corim.UnsignedCorim
	if rim.FromCBOR(configuration.CoRIM) != nil {
		t.Fatal("CoRIM")
	}
	changed := false
	for i := range rim.Tags {
		var cm comid.Comid
		if cm.FromCBOR(rim.Tags[i].Content) != nil {
			t.Fatal("CoMID")
		}
		if cm.Triples.ReferenceValues != nil {
			for j := range cm.Triples.ReferenceValues.Values {
				for k := range cm.Triples.ReferenceValues.Values[j].Measurements.Values {
					m := &cm.Triples.ReferenceValues.Values[j].Measurements.Values[k]
					key, _ := m.Key.GetKeyUint()
					if key == 10 || key == 11 {
						(*m.Val.Digests)[0].Value[0] ^= 1
						changed = true
					}
				}
			}
		}
		raw, err := cm.ToCBOR()
		if err != nil {
			t.Fatal("modified reference")
		}
		rim.Tags[i].Content = raw
	}
	if !changed {
		t.Fatal("snapshot baseline missing")
	}
	var err error
	configuration.CoRIM, err = rim.ToCBOR()
	if err != nil {
		t.Fatal("CoRIM encode")
	}
	engine, err := New(testSigner(t), encode(configuration))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	request := Request{4, SnapshotContext, nonce, encode(ev), engine.materialSHA256, engine.modelSHA256}
	if *verifyEAR(t, engine, request).Submods["SEVSNP"].Status != ear.TrustTierContraindicated {
		t.Fatal("snapshot references did not affect native OPA outcome")
	}
}

func TestSnapshotConcurrent(t *testing.T) {
	cfg, ev, nonce := snapshotFixture(t)
	engine, err := New(testSigner(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	results := make(chan bool, 4)
	for i := 0; i < 4; i++ {
		positive := i%2 == 0
		n := bytes.Clone(nonce)
		if !positive {
			n[0] ^= 1
		}
		r := Request{4, SnapshotContext, n, encode(ev), engine.materialSHA256, engine.modelSHA256}
		go func() {
			raw, err := engine.Verify(t.Context(), encode(r))
			if err != nil {
				results <- false
				return
			}
			alg, pub, _ := engine.signer.GetEARSigningPublicKey()
			var result ear.AttestationResult
			if result.Verify(raw, alg, pub) != nil {
				results <- false
				return
			}
			results <- ((*result.Submods["SEVSNP"].Status == ear.TrustTierAffirming) == positive)
		}()
	}
	for i := 0; i < 4; i++ {
		if !<-results {
			t.Fatal("snapshot invocation isolation failed")
		}
	}
}
