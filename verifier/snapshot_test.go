package verifier

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/google/go-sev-guest/kds"
	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/ima"
	"github.com/jandigitrust/confido/internal/profiles/azurehcl"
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
func snapshotFixture(t *testing.T) ([]byte, azurehcl.SnapshotEvidence, []byte) {
	return makeSnapshot(t, false, nil)
}
func makeSnapshot(t *testing.T, measured bool, change func(*azurehcl.SnapshotEvidence)) ([]byte, azurehcl.SnapshotEvidence, []byte) {
	return signedSnapshot(t, measured, change, tpm2.AlgSHA256)
}
func signedSnapshot(t *testing.T, measured bool, change func(*azurehcl.SnapshotEvidence), bank tpm2.Algorithm) ([]byte, azurehcl.SnapshotEvidence, []byte) {
	return signFixture(t, measured, change, bank, nil)
}

type strictFixture struct {
	report         string
	isolateReplay  bool
	floor          uint64
	changeReport   func([]byte)
	changeEvidence func(*azurehcl.SnapshotEvidence)
}

func signFixture(t *testing.T, measured bool, change func(*azurehcl.SnapshotEvidence), bank tpm2.Algorithm, strict *strictFixture) ([]byte, azurehcl.SnapshotEvidence, []byte) {
	t.Helper()
	if change == nil && strict != nil {
		change = strict.changeEvidence
	}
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
	when := time.Now().Add(-time.Hour)
	builder := stest.AmdSignerBuilder{Keys: stest.DefaultAmdKeys(), ProductName: "Milan-B1", CSPID: "go-sev-guest", ArkCreationTime: when, AskCreationTime: when, AsvkCreationTime: when, VcekCreationTime: when, VlekCreationTime: when}
	if strict != nil {
		builder.HWID[0] = 42
		builder.TCB = 2
		builder.VcekCustom.Extensions = stest.CustomExtensions(kds.TCBParts{BlSpl: 2}, builder.HWID[:], "", "Milan-B1")
		copy(raw[416:480], builder.HWID[:])
		raw[384] = 2                          // Reported BL SPL matches certified BL SPL.
		raw[56], raw[480], raw[496] = 4, 4, 1 // Current, Committed and Launch have distinct roles.
		switch strict.report {
		case "hwid":
			raw[416]++
		case "masked":
			clear(raw[416:480])
		case "lower":
			raw[384]--
		case "higher":
			raw[384]++
		case "provisional":
			raw[480]--
		case "missing", "malformed":
			exts := builder.VcekCustom.Extensions
			for i, x := range exts {
				if x.Id.Equal(kds.OidBlSpl) {
					if strict.report == "missing" {
						exts = append(exts[:i], exts[i+1:]...)
					} else {
						exts[i].Value = []byte{2, 1}
					}
					break
				}
			}
			builder.VcekCustom.Extensions = exts
		}
		if strict.changeReport != nil {
			strict.changeReport(raw[:])
		}
	}
	signer, err := builder.TestOnlyCertChain()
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
	ev := azurehcl.SnapshotEvidence{Profile: SnapshotProfile, HCL: hcl, Certificates: table, Certificate: certificate, IMA: []ima.Entry{{Name: "boot_aggregate", PCR: 10, TemplateHash: string(bytes.Repeat([]byte("0"), 64)), Template: "ima-ng", Algorithm: "sha256", FileHash: string(bytes.Repeat([]byte("0"), 64)), Filename: "boot_aggregate"}}}
	for i := 0; i < 11; i++ {
		ev.PCRs = append(ev.PCRs, bytes.Repeat([]byte{byte(i)}, 32))
	}
	nonce := bytes.Repeat([]byte{7}, 32)
	if measured {
		ev.Profile = MeasuredProfile
		ev.IMA[0].FileHash = contracts.Digest(bytes.Join(ev.PCRs[:10], nil))
		ev.IMA[0].TemplateHash = ev.IMA[0].TemplateHash[:40]
		for _, name := range []string{"a.ko", "b.ko"} {
			entry := ev.IMA[0]
			entry.Name = name
			entry.Filename = name
			ev.IMA = append(ev.IMA, entry)
		}
	}
	if strict != nil {
		ev.Profile = StrictProfile
		pcr := make([]byte, 32)
		for i, entry := range ev.IMA {
			data, ok := ima.TemplateData(entry)
			if !ok {
				t.Fatal("strict fixture entry")
			}
			ev.IMA[i].TemplateHash = fmt.Sprintf("%x", sha1.Sum(data))
			event := sha256.Sum256(data)
			next := sha256.Sum256(append(pcr, event[:]...))
			pcr = next[:]
		}
		ev.PCRs[10] = pcr
	}
	enrolledPCR := bytes.Clone(ev.PCRs[10])
	if strict != nil && strict.isolateReplay && change != nil {
		change(&ev)
		enrolledPCR = bytes.Clone(ev.PCRs[10])
		change = nil
	}
	baseline, err := ima.Canonical(ev.IMA, measured)
	if err != nil {
		t.Fatal("baseline")
	}
	baselineHash := sha256.Sum256(baseline)
	if change != nil {
		change(&ev)
	}
	// The synthetic producer signs even intentionally unsupported field encodings.
	// Its fixture strings have no HTML characters requiring special escaping.
	ima, err := json.Marshal(ev.IMA)
	if err != nil {
		t.Fatal("IMA")
	}
	logHash := sha256.Sum256(ima)
	transcript := append(bytes.Clone(nonce), certificate...)
	transcript = append(transcript, logHash[:]...)
	extra := sha256.Sum256(transcript)
	concat := bytes.Join(ev.PCRs, nil)
	pcrHash := sha256.Sum256(concat)
	att := tpm2.AttestationData{Magic: 0xff544347, Type: tpm2.TagAttestQuote, ExtraData: extra[:], AttestedQuoteInfo: &tpm2.QuoteInfo{PCRSelection: tpm2.PCRSelection{Hash: bank, PCRs: []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}, PCRDigest: pcrHash[:]}}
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
	contracts.Decode(configFixture(t, 0), &cfg)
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
			if strict != nil {
				for i, m := range ref.Measurements.Values {
					id, _ := m.Key.GetKeyUint()
					if id == 647 {
						ref.Measurements.Values[i].Val.SVN = comid.MustNewTaggedMinSVN(strict.floor)
					}
				}
			}
			cm.Triples.ReferenceValues.Values = []comid.ValueTriple{*ref}
			snap := *ref
			snap.Environment.Class = comid.NewClassOID(azurehcl.EnvironmentOID)
			snap.Measurements.Values = append([]comid.Measurement(nil), ref.Measurements.Values...)
			// Construct a digest measurement, assigning explicit snapshot reference keys.
			for _, pair := range []struct {
				key   uint64
				value []byte
			}{{10, enrolledPCR}, {11, baselineHash[:]}} {
				m := comid.Measurement{}
				m.Key, _ = comid.NewMkeyUint(pair.key)
				d := comid.Digests{*comid.NewDigestIntAlg(1, pair.value)}
				m.Val.Digests = &d
				snap.Measurements.Values = append(snap.Measurements.Values, m)
			}
			if measured {
				m := comid.Measurement{}
				m.Key, _ = comid.NewMkeyUint(uint64(12))
				m.Val.RawValue = comid.NewRawValueFromBytes(baseline)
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
	if measured {
		cfg.SchemaVersion = 3
		if _, err := corim.UnmarshalAndValidateUnsignedCorimFromCBOR(cfg.CoRIM); err != nil {
			t.Fatal(err)
		}
		cfg.Model.ID = MeasuredModel
	}
	if strict != nil {
		cfg.SchemaVersion, cfg.Model.ID = 4, StrictModel
	}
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
			var altered azurehcl.SnapshotEvidence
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
	if contracts.Decode(cfg, &configuration) != nil {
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

func TestMeasuredSnapshot(t *testing.T) {
	cases := []struct {
		name, boot string
		exact      bool
		change     func(*azurehcl.SnapshotEvidence)
	}{
		{"positive", "match", true, nil},
		{"boot_pcr", "mismatch", true, func(e *azurehcl.SnapshotEvidence) { e.PCRs[9][0] ^= 1 }},
		{"absent", "missing", false, func(e *azurehcl.SnapshotEvidence) { e.IMA = e.IMA[1:] }},
		{"ambiguous", "ambiguous", false, func(e *azurehcl.SnapshotEvidence) { e.IMA = append(e.IMA, e.IMA[0]) }},
		{"missing_suffix", "match", false, func(e *azurehcl.SnapshotEvidence) { e.IMA = e.IMA[:2] }},
		{"extra_duplicate", "match", false, func(e *azurehcl.SnapshotEvidence) { e.IMA = append(e.IMA, e.IMA[2]) }},
		{"order", "match", false, func(e *azurehcl.SnapshotEvidence) { e.IMA[2], e.IMA[1] = e.IMA[1], e.IMA[2] }},
		{"content", "match", false, func(e *azurehcl.SnapshotEvidence) { e.IMA[1].Filename = "different" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, ev, nonce := makeSnapshot(t, true, c.change)
			engine, err := New(testSigner(t), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer engine.Close()
			r := Request{4, MeasuredContext, nonce, encode(ev), engine.materialSHA256, engine.modelSHA256}
			app := verifyEAR(t, engine, r).Submods["SEVSNP"]
			var facts struct {
				Measurement ima.Comparison `json:"measurement"`
			}
			if app.VeraisonAnnotatedEvidence == nil || json.Unmarshal(encode((*app.VeraisonAnnotatedEvidence)["confido_authenticated_v1"]), &facts) != nil {
				t.Fatal("authenticated comparison missing")
			}
			m := facts.Measurement
			if m.Boot != c.boot || m.Exact != c.exact || m.Expected != 3 || m.Observed != len(ev.IMA) || (!c.exact && len(m.Differences) == 0) {
				t.Fatalf("unexpected bounded comparison: %+v", m)
			}
			switch c.name {
			case "order":
				if len(m.Differences) != 2 || m.Differences[0].Index != 1 || m.Differences[1].Index != 2 {
					t.Fatal("order diagnostics")
				}
			case "content":
				if m.Differences[0].Index != 1 || len(m.Differences[0].Fields) != 1 || m.Differences[0].Fields[0] != "filename_hint" {
					t.Fatal("field diagnostics")
				}
			case "extra_duplicate", "ambiguous":
				if m.Differences[0].Index != 3 || m.Differences[0].Fields[0] != "extra" {
					t.Fatal("suffix diagnostics")
				}
			case "missing_suffix":
				if m.Differences[0].Index != 2 || m.Differences[0].Fields[0] != "missing" {
					t.Fatal("missing diagnostics")
				}
			}
			if (*app.Status == ear.TrustTierAffirming) != (c.name == "positive") {
				t.Fatal("unexpected native status")
			}
		})
	}
}

func TestMeasuredUnsupportedEncoding(t *testing.T) {
	for _, variant := range []string{"sha1_file", "sha1_bank", "padding"} {
		t.Run(variant, func(t *testing.T) {
			bank := tpm2.AlgSHA256
			if variant == "sha1_bank" {
				bank = tpm2.AlgSHA1
			}
			cfg, ev, nonce := signedSnapshot(t, true, func(e *azurehcl.SnapshotEvidence) {
				if variant == "sha1_file" {
					e.IMA[0].Algorithm = "sha1"
					e.IMA[0].FileHash = e.IMA[0].FileHash[:40]
				}
				if variant == "padding" {
					e.HCL = append(e.HCL, 1)
				}
			}, bank)
			engine, err := New(testSigner(t), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer engine.Close()
			r := Request{4, MeasuredContext, nonce, encode(ev), engine.materialSHA256, engine.modelSHA256}
			app := verifyEAR(t, engine, r).Submods["SEVSNP"]
			if *app.Status == ear.TrustTierAffirming {
				t.Fatal("unsupported encoding affirmed")
			}
		})
	}
}
