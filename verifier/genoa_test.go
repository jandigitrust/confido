package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/httpapi"
	"github.com/jandigitrust/confido/internal/ima"
	"github.com/jandigitrust/confido/internal/profiles/azurehcl"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-sev-guest/abi"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/services/vts/earsigner"
)

// These authorities come from the November 24 stage enrollment. Never derive
// either pin from the snapshot, archive verification result or collected PCRs.
const genoaPolicy = "7d3cf06255a691ecec351bfbeaa147317eb2de272a96969d437b051e8aceb3c1"

// Frozen result of translating the stage enrollment and fixed measured Rego.
const genoaMaterial = "141bd4de4824a6c69267ae75ec7b3bd05cd5efef409204f5a97b45ee77fdbc78"
const strictGenoaModel = "62722591d581217fc6532c102668cb6b569e5e545c7b1ef0d9dd74a192c5d72e"
const genoaModel = "892bb5920e3f5ff94b36686b71a1943716cfd2de7cdd03f601dd39e45232184d"
const genoaReference = "31d1655c424507116f1f39adbbab5d02b35524756fb7c95eb5fce4ca7672086b"

func readPrivate(t *testing.T, path string) []byte {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxBundle {
		t.Fatal("missing or oversized private input")
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) > MaxBundle {
		t.Fatal("private input read")
	}
	return b
}

func refDigest(key uint64, alg int, data []byte) comid.Measurement {
	var m comid.Measurement
	m.Key, _ = comid.NewMkeyUint(key)
	ds := comid.Digests{*comid.NewDigestIntAlg(alg, data)}
	m.Val.Digests = &ds
	return m
}

// Translate only the independently pinned fields. The upstream template supplies
// the registered profile and structural identifiers. Every key and measurement
// triple is replaced. Collateral from the archive is subject to pinned ARK trust.
func genoaConfig(t *testing.T, policy, reference, chain []byte) ([]byte, []byte, []byte) {
	t.Helper()
	if contracts.Digest(policy) != genoaPolicy || contracts.Digest(reference) != genoaReference {
		t.Fatal("stage authority pin")
	}
	var p struct {
		Platform struct {
			Product string
			ARK     string   `json:"ark_sha256"`
			Launch  string   `json:"launch_measurement"`
			TCB     [4]uint8 `json:"minimum_tcb"`
		}
	}
	var baseline struct {
		IMA []ima.Entry `json:"ima_measurements"`
		PCR string      `json:"pcr10_sha256"`
	}
	if json.Unmarshal(policy, &p) != nil || contracts.Decode(reference, &baseline) != nil {
		t.Fatal("stage metadata")
	}
	ask, rest := pem.Decode(chain)
	ark, rest := pem.Decode(rest)
	if ask == nil || ark == nil || len(bytes.TrimSpace(rest)) != 0 || contracts.Digest(ark.Bytes) != p.Platform.ARK {
		t.Fatal("stage ARK pin")
	}
	root, err := x509.ParseCertificate(ark.Bytes)
	if err != nil || p.Platform.Product != "Genoa" || root.Subject.CommonName != "ARK-Genoa" {
		t.Fatal("product authority")
	}
	launch, err := hex.DecodeString(p.Platform.Launch)
	if err != nil || len(launch) != 48 {
		t.Fatal("launch pin")
	}
	pcr, err := hex.DecodeString(baseline.PCR)
	if err != nil || len(pcr) != 32 {
		t.Fatal("PCR enrollment")
	}
	manifest, err := ima.Canonical(baseline.IMA, true)
	if err != nil {
		t.Fatal("IMA enrollment")
	}
	logHash, _ := hex.DecodeString(contracts.Digest(manifest))
	tc := p.Platform.TCB
	packed := uint64(tc[0]) | uint64(tc[1])<<8 | uint64(tc[2])<<48 | uint64(tc[3])<<56
	var cfg Configuration
	if contracts.Decode(configFixture(t, 0), &cfg) != nil {
		t.Fatal("template")
	}
	var rim corim.UnsignedCorim
	if rim.FromCBOR(cfg.CoRIM) != nil {
		t.Fatal("template CoRIM")
	}
	for i := range rim.Tags {
		var cm comid.Comid
		if cm.FromCBOR(rim.Tags[i].Content) != nil {
			t.Fatal("template CoMID")
		}
		if cm.Triples.AttestVerifKeys != nil {
			anchor := (*cm.Triples.AttestVerifKeys)[0]
			anchor.Environment = comid.Environment{Class: &comid.Class{Vendor: &root.Subject.Organization[0], Model: &root.Subject.CommonName}}
			k, err := comid.NewPKIXBase64Cert(string(pem.EncodeToMemory(ark)))
			if err != nil {
				t.Fatal("anchor")
			}
			anchor.VerifKeys = comid.CryptoKeys{k}
			*cm.Triples.AttestVerifKeys = []comid.KeyTriple{anchor}
		}
		if cm.Triples.ReferenceValues != nil {
			platform := comid.ValueTriple{}
			platform.Environment.Class = comid.NewClassOID("1.3.6.1.4.1.3704.3.1")
			platform.Environment.Instance, _ = comid.NewBytesInstance(launch)
			var tcb comid.Measurement
			tcb.Key, _ = comid.NewMkeyUint(uint64(647))
			tcb.Val.SVN = comid.MustNewTaggedMinSVN(packed)
			launchRef := refDigest(641, 7, launch)
			platform.Measurements.Values = []comid.Measurement{launchRef, tcb}
			snap := platform
			snap.Environment.Class = comid.NewClassOID(azurehcl.EnvironmentOID)
			var entries comid.Measurement
			entries.Key, _ = comid.NewMkeyUint(uint64(12))
			entries.Val.RawValue = comid.NewRawValueFromBytes(manifest)
			snap.Measurements.Values = []comid.Measurement{launchRef, refDigest(10, 1, pcr), refDigest(11, 1, logHash), entries}
			cm.Triples.ReferenceValues.Values = []comid.ValueTriple{platform, snap}
		}
		rim.Tags[i].Content, err = cm.ToCBOR()
		if err != nil {
			t.Fatal("CoMID encoding")
		}
	}
	cfg.CoRIM, err = rim.ToCBOR()
	if err != nil {
		t.Fatal("CoRIM encoding")
	}
	cfg.SchemaVersion = 3
	cfg.Model.ID = MeasuredModel
	return encode(cfg), ark.Bytes, ask.Bytes
}

// Opt-in private replay. No credentials, signed messages, raw evidence or
// application identities are logged. Only hashes and outcome metadata leave the test.
func TestGenoaHardware(t *testing.T) {
	for _, selected := range []string{MeasuredContext, StrictContext} {
		t.Run(selected, func(t *testing.T) { qualifyGenoa(t, selected) })
	}
}
func qualifyGenoa(t *testing.T, selected string) {
	archive := os.Getenv("CONFIDO_GENOA_ARCHIVE")
	if archive == "" {
		t.Skip("private Genoa acceptance inputs required")
	}
	rawArchive := readPrivate(t, archive)
	if contracts.Digest(rawArchive) != "330d27102c47deba4807e2817a76255b6f44076d940106e0cb6d421b6e3d6a05" {
		t.Fatal("recorded archive identity")
	}
	var a struct {
		Inputs  map[string][]byte
		Context struct {
			Nonce []byte `json:"expected_nonce_base64"`
		}
	}
	if json.Unmarshal(rawArchive, &a) != nil {
		t.Fatal("archive shape")
	}
	cfg, ark, ask := genoaConfig(t, readPrivate(t, os.Getenv("CONFIDO_GENOA_POLICY")), a.Inputs["reference"], a.Inputs["amd_chain"])
	wantModel := genoaModel
	if selected == StrictContext {
		var c Configuration
		if contracts.Decode(cfg, &c) != nil {
			t.Fatal("configuration")
		}
		c.SchemaVersion, c.Model.ID = 4, StrictModel
		cfg = encode(c)
		wantModel = strictGenoaModel
	}
	table := abi.CertsFromProto(&spb.CertificateChain{ArkCert: ark, AskCert: ask, VcekCert: a.Inputs["vcek"]}).Marshal()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("signer")
	}
	jw, _ := jwk.Import(key)
	jwkBytes := encode(jw)
	signer := &earsigner.JWT{}
	if signer.Init(earsigner.Cfg{Alg: "EdDSA"}, jwkBytes) != nil {
		t.Fatal("signer init")
	}
	engine, err := New(signer, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if engine.materialSHA256 != genoaMaterial || engine.modelSHA256 != wantModel {
		t.Fatalf("stage material/model drift: %s", engine.modelSHA256)
	}
	h, err := httpapi.NewHTTPHandler(engine, 4, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server, httpClient := snapshotTLSHost(t, h)
	identity := httpClient.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
	pk, err := x509.MarshalPKCS8PrivateKey(identity.PrivateKey)
	if err != nil {
		t.Fatal("mTLS identity")
	}
	dir := t.TempDir()
	write := func(k string, b []byte) {
		if os.WriteFile(filepath.Join(dir, k), b, 0600) != nil {
			t.Fatal("private temp file")
		}
	}
	write("config", encode(map[string]json.RawMessage{"admission": cfg, "key": jwkBytes}))
	write("key", key.Public().(ed25519.PublicKey))
	write("table", table)
	write("ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.TLS.Certificates[0].Certificate[1]}))
	write("identity", append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.Certificate[0]}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})...))
	call := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Getenv("CONFIDO_SNAPSHOT_CLI"), args...)
		cmd.Dir = dir
		o, err := cmd.Output()
		if err != nil {
			t.Fatalf("consumer %s failed", args[0])
		}
		return o
	}
	var records []map[string]any
	var archivedCert []byte
	for _, source := range []string{"recorded", "fresh"} {
		wire, nonce := a.Inputs["report"], a.Context.Nonce
		if source == "fresh" {
			if os.Getenv("CONFIDO_GENOA_WIRE") == "" {
				continue
			}
			wire = readPrivate(t, os.Getenv("CONFIDO_GENOA_WIRE"))
			nonce = readPrivate(t, os.Getenv("CONFIDO_GENOA_NONCE"))
		}
		write("wire", wire)
		write("nonce", nonce)
		request := call("prepare-wire", engine.context, "wire", "table", "nonce", engine.materialSHA256, engine.modelSHA256)
		write("request", request)
		start, end := time.Now().Unix()-5, time.Now().Unix()+60
		if source == "fresh" {
			start, err = strconv.ParseInt(os.Getenv("CONFIDO_GENOA_STARTED"), 10, 64)
			if err != nil {
				t.Fatal("fresh attempt needs local challenge start time")
			}
			end = start + 120
		}
		expected := call("prepare", engine.context, "request", "nonce", engine.materialSHA256, engine.modelSHA256, fmt.Sprint(start), fmt.Sprint(end))
		write("expected", expected)
		for _, args := range [][]string{{"appraise-native", os.Getenv("CONFIDO_SNAPSHOT_LIBRARY"), "config", "request", "key", "expected"}, {"appraise-remote", server.URL + "/v4/appraise", "request", "key", "expected", "ca", "identity"}} {
			result := call(args...)
			outcome := consumerOutcome(t, result)
			if outcome != "affirming" {
				t.Fatalf("%s %s outcome %s", source, args[0], outcome)
			}
			var ear struct {
				Token  string
				Claims struct {
					IAT     int64
					Submods map[string]struct {
						Annotations map[string]json.RawMessage `json:"ear.veraison.annotated-evidence"`
					}
				}
			}
			if json.Unmarshal(result, &ear) != nil {
				t.Fatal("admitted claims")
			}
			var facts struct {
				Measurement    ima.Comparison
				Replay         ima.ReplayResult
				Correspondence bool `json:"vcek_correspondence"`
			}
			if json.Unmarshal(ear.Claims.Submods["SEVSNP"].Annotations["confido_authenticated_v1"], &facts) != nil || !facts.Measurement.Exact || facts.Measurement.Boot != "match" {
				t.Fatal("missing measured assurance")
			}
			if selected == StrictContext && (!facts.Replay.Match || !facts.Correspondence || facts.Replay.Processed != facts.Measurement.Observed) {
				t.Fatal("missing strict assurance")
			}
			if source == "recorded" && args[0] == "appraise-native" {
				for _, variant := range []string{"signature", "wrong_context", "wrong_selection", "expired", "unrelated_challenge"} {
					token := ear.Token
					var exp map[string]any
					if json.Unmarshal(expected, &exp) != nil {
						t.Fatal("expectation")
					}
					switch variant {
					case "signature":
						parts := strings.Split(token, ".")
						sig, err := base64.RawURLEncoding.DecodeString(parts[2])
						if err != nil {
							t.Fatal("JWS")
						}
						sig[0] ^= 1
						parts[2] = base64.RawURLEncoding.EncodeToString(sig)
						token = strings.Join(parts, ".")
					case "wrong_context":
						exp["context"] = SnapshotContext
					case "wrong_selection":
						exp["model_sha256"] = contracts.Digest(nil)
					case "expired":
						exp["not_after"] = start - 1
					case "unrelated_challenge":
						exp["nonce"] = base64.URLEncoding.EncodeToString(make([]byte, 32))
					}
					write("bad-token", []byte(token))
					write("bad-expected", encode(exp))
					cmd := exec.CommandContext(t.Context(), os.Getenv("CONFIDO_SNAPSHOT_CLI"), "admit", "bad-token", "key", "bad-expected")
					cmd.Dir = dir
					if _, ok := cmd.Run().(*exec.ExitError); !ok {
						t.Fatal("expected Rust admission rejection", variant)
					}
					records = append(records, map[string]any{"source": "recorded EAR", "case": variant, "result": "result-admission failure"})
				}
			}
			records = append(records, map[string]any{"source": source, "consumer": args[0], "verifier_public_key_sha256": contracts.Digest(key.Public().(ed25519.PublicKey)), "native_status": outcome, "rust_admitted": true, "ear_sha256": contracts.Digest([]byte(ear.Token)), "not_before": start, "not_after": end, "issued_at": ear.Claims.IAT, "wire_sha256": contracts.Digest(wire), "nonce_sha256": contracts.Digest(nonce), "request_sha256": contracts.Digest(request), "material_sha256": engine.materialSHA256, "model_sha256": engine.modelSHA256, "measurement": facts.Measurement, "context": selected, "replay": facts.Replay, "vcek_correspondence": facts.Correspondence})
		}
		var current Request
		var original azurehcl.SnapshotEvidence
		if contracts.Decode(request, &current) != nil || contracts.Decode(current.Evidence, &original) != nil {
			t.Fatal("prepared snapshot")
		}
		live := source == "fresh" && os.Getenv("CONFIDO_JAN_LIVE") == "1"
		adapters := runSDKConsumers(t, cfg, original, nonce, wire, live)
		records = append(records, map[string]any{"source": source, "context": selected, "live_collector": live, "sdk_outcomes": adapters})
		if source == "recorded" {
			archivedCert = bytes.Clone(original.Certificate)
		} else {
			if bytes.Equal(archivedCert, original.Certificate) {
				t.Fatal("fresh stage needs a distinct isolated certificate for substitution test")
			}
			original.Certificate = archivedCert
			current.Evidence = encode(original)
			changed := encode(current)
			token, err := engine.Verify(t.Context(), changed)
			if err != nil {
				t.Fatal("mixed snapshot invocation")
			}
			write("token", token)
			write("request", changed)
			write("expected", call("prepare", engine.context, "request", "nonce", engine.materialSHA256, engine.modelSHA256, fmt.Sprint(start), fmt.Sprint(end)))
			status := consumerOutcome(t, call("admit", "token", "key", "expected"))
			if status != "contraindicated" {
				t.Fatal("mixed snapshots did not yield native negative")
			}
			records = append(records, map[string]any{"source": "fresh mutation", "case": "recorded certificate with fresh quote", "native_status": status, "rust_admitted": true})
		}

		if source == "recorded" {
			for _, variant := range []string{"nonce", "certificate", "ima", "pcr", "signature", "wrong_reference", "selection", "context"} {
				var r Request
				if contracts.Decode(request, &r) != nil {
					t.Fatal("request")
				}
				var ev azurehcl.SnapshotEvidence
				if contracts.Decode(r.Evidence, &ev) != nil {
					t.Fatal("evidence")
				}
				use := engine
				switch variant {
				case "nonce":
					r.Nonce[0] ^= 1
				case "certificate":
					ev.Certificate[len(ev.Certificate)-1] ^= 1
				case "ima":
					ev.IMA[1].Filename = "modified"
				case "pcr":
					ev.PCRs[0][0] ^= 1
				case "signature":
					ev.Signature[0] ^= 1
				case "selection":
					r.ModelSHA256 = contracts.Digest([]byte("unapproved"))
				case "context":
					r.Context = SnapshotContext
				case "wrong_reference":
					negativeCfg := alterPCRReference(t, cfg)
					use, err = New(signer, negativeCfg)
					if err != nil {
						t.Fatal("negative admission")
					}
					defer use.Close()
					r.MaterialSHA256 = use.materialSHA256
				}
				r.Evidence = encode(ev)
				raw := encode(r)
				token, err := use.Verify(t.Context(), raw)
				if variant == "selection" || variant == "context" {
					expectedKind := "invalid_policy"
					if variant == "context" {
						expectedKind = "unsupported_profile"
					}
					if f, ok := err.(*Failure); !ok || f.Kind != expectedKind {
						t.Fatal("unexpected invocation outcome")
					}
					records = append(records, map[string]any{"source": "recorded mutation", "case": variant, "invocation_error": expectedKind})
					continue
				}
				if err != nil {
					t.Fatalf("mutation invocation %s", variant)
				}
				write("token", token)
				write("request", raw)
				write("nonce", r.Nonce)
				write("expected", call("prepare", engine.context, "request", "nonce", r.MaterialSHA256, r.ModelSHA256, fmt.Sprint(start), fmt.Sprint(end)))
				result := call("admit", "token", "key", "expected")
				outcome := consumerOutcome(t, result)
				if outcome == "affirming" {
					t.Fatalf("mutation affirmed %s", variant)
				}
				var signed struct {
					Claims struct {
						Submods map[string]struct {
							Annotations map[string]json.RawMessage `json:"ear.veraison.annotated-evidence"`
						}
					}
				}
				if json.Unmarshal(result, &signed) != nil {
					t.Fatal("admission projection")
				}
				facts := signed.Claims.Submods["SEVSNP"].Annotations["confido_authenticated_v1"]
				if variant == "wrong_reference" {
					var v struct {
						Verified    bool
						Match       bool `json:"snapshot_reference_match"`
						Measurement ima.Comparison
					}
					if json.Unmarshal(facts, &v) != nil || !v.Verified || v.Match || !v.Measurement.Exact || v.Measurement.Boot != "match" || outcome != "contraindicated" {
						t.Fatal("reference mutation missed OPA boundary")
					}
				}
				records = append(records, map[string]any{"source": "recorded mutation", "case": variant, "native_status": outcome, "rust_admitted": true, "authenticated_measurement": facts != nil, "request_sha256": contracts.Digest(raw), "material_sha256": r.MaterialSHA256})
			}
		}

	}
	if dst := os.Getenv("CONFIDO_GENOA_RECORD"); dst != "" {
		if selected == StrictContext {
			dst += ".strict.json"
		}
		if os.WriteFile(dst, encode(records), 0600) != nil {
			t.Fatal("record write")
		}
	}
}

// Change only the enrolled PCR10, preserving the authentic evidence and log reference.
func alterPCRReference(t *testing.T, raw []byte) []byte {
	t.Helper()
	var cfg Configuration
	var rim corim.UnsignedCorim
	if contracts.Decode(raw, &cfg) != nil || rim.FromCBOR(cfg.CoRIM) != nil {
		t.Fatal("invalid original configuration")
	}
	changed := 0
	for i := range rim.Tags {
		var cm comid.Comid
		if cm.FromCBOR(rim.Tags[i].Content) != nil {
			t.Fatal("invalid tag")
		}
		if refs := cm.Triples.ReferenceValues; refs != nil {
			for _, ref := range refs.Values {
				for _, m := range ref.Measurements.Values {
					id, _ := m.Key.GetKeyUint()
					if id == 10 {
						(*m.Val.Digests)[0].Value[0] ^= 1
						changed++
					}
				}
			}
		}
		var err error
		rim.Tags[i].Content, err = cm.ToCBOR()
		if err != nil {
			t.Fatal("CoMID encode")
		}
	}
	if changed != 1 {
		t.Fatal("PCR enrollment")
	}
	var err error
	cfg.CoRIM, err = rim.ToCBOR()
	if err != nil {
		t.Fatal("CoRIM encode")
	}
	return encode(cfg)
}
