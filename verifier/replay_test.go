package verifier

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/ima"
	"github.com/jandigitrust/confido/internal/profiles/azurehcl"
	"strings"
	"testing"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/veraison/ear"
)

// Generated independently with Python struct.pack("<I", n) and hashlib,
// checked against the binary template payload layout of the selected kernel.
func TestIMAReferenceVector(t *testing.T) {
	e := ima.Entry{Name: "test.ko", PCR: 10, Template: "ima-ng", Algorithm: "sha256", Filename: "/lib/test.ko",
		FileHash:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		TemplateHash: "42a8373638c901a15a12dd9c1e5cbc7d5113a5c4"}
	raw, ok := ima.TemplateData(e)
	if !ok || hex.EncodeToString(raw) != "280000007368613235363a00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0d0000002f6c69622f746573742e6b6f00" || contracts.Digest(raw) != "8e70c4fd31eea38a5862860a772a37bc8dab1bfa1c6aced19d9095186e2e952c" {
		t.Fatal("ima-ng serialization")
	}
	target, _ := hex.DecodeString("7c79f6ea9108d0055bd921898c4ff99edb722485c118dad233bc622344563311")
	if !ima.Replay([]ima.Entry{e}, target).Match {
		t.Fatal("reference PCR")
	}
	for _, i := range []int{0, 11, len(raw) - 1} {
		corrupt := bytes.Clone(raw)
		corrupt[i] ^= 1
		e.TemplateHash = fmt.Sprintf("%x", sha1.Sum(corrupt))
		if ima.Replay([]ima.Entry{e}, target).Status != "display_mismatch" {
			t.Fatal("length/terminator substitution")
		}
	}
}

func strictAppraisal(t *testing.T, fixture strictFixture, change func(*azurehcl.SnapshotEvidence), bank tpm2.Algorithm) (*ear.Appraisal, map[string]any) {
	t.Helper()
	cfg, ev, nonce := signFixture(t, true, change, bank, &fixture)
	engine, err := New(testSigner(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	app := verifyEAR(t, engine, Request{4, StrictContext, nonce, encode(ev), engine.materialSHA256, engine.modelSHA256}).Submods["SEVSNP"]
	var facts map[string]any
	if app.VeraisonAnnotatedEvidence != nil {
		_ = json.Unmarshal(encode((*app.VeraisonAnnotatedEvidence)["confido_authenticated_v1"]), &facts)
	}
	return app, facts
}

// Sign every altered log and quote. Enroll the altered manifest and quoted
// value in this test domain to isolate the extra OPA replay prerequisite.
func TestStrictContentReplay(t *testing.T) {
	for _, c := range []struct {
		name, status string
		change       func(*azurehcl.SnapshotEvidence)
	}{
		{"positive", "match", nil},
		{"payload", "display_mismatch", func(e *azurehcl.SnapshotEvidence) { e.IMA[1].FileHash = strings.Repeat("12", 32) }},
		{"display", "display_mismatch", func(e *azurehcl.SnapshotEvidence) { e.IMA[1].TemplateHash = strings.Repeat("12", 20) }},
		{"filename", "display_mismatch", func(e *azurehcl.SnapshotEvidence) { e.IMA[1].Filename = "/other/a.ko" }},
		{"violation", "violation", func(e *azurehcl.SnapshotEvidence) { e.IMA[1].TemplateHash = strings.Repeat("0", 40) }},
		{"ambiguous_name", "unsupported_event", func(e *azurehcl.SnapshotEvidence) { e.IMA[1].Filename = "/contains space/a.ko" }},
		{"basename", "unsupported_event", func(e *azurehcl.SnapshotEvidence) { e.IMA[1].Name = "different" }},
		{"missing", "pcr_mismatch", func(e *azurehcl.SnapshotEvidence) { e.IMA = e.IMA[:2] }},
		{"extra", "pcr_mismatch", func(e *azurehcl.SnapshotEvidence) {
			entry := e.IMA[2]
			entry.Name = "extra"
			entry.Filename = "extra"
			raw, _ := ima.TemplateData(entry)
			entry.TemplateHash = fmt.Sprintf("%x", sha1.Sum(raw))
			e.IMA = append(e.IMA, entry)
		}},
		{"duplicate", "pcr_mismatch", func(e *azurehcl.SnapshotEvidence) { e.IMA = append(e.IMA, e.IMA[2]) }},
		{"order", "pcr_mismatch", func(e *azurehcl.SnapshotEvidence) { e.IMA[1], e.IMA[2] = e.IMA[2], e.IMA[1] }},
		{"target", "pcr_mismatch", func(e *azurehcl.SnapshotEvidence) { e.PCRs[10][0] ^= 1 }},
		{"initial", "pcr_mismatch", func(e *azurehcl.SnapshotEvidence) {
			pcr := bytes.Repeat([]byte{1}, 32)
			for _, entry := range e.IMA {
				d, _ := ima.TemplateData(entry)
				v := sha256.Sum256(d)
				n := sha256.Sum256(append(pcr, v[:]...))
				pcr = n[:]
			}
			e.PCRs[10] = pcr
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			app, facts := strictAppraisal(t, strictFixture{isolateReplay: true}, c.change, tpm2.AlgSHA256)
			var r ima.ReplayResult
			var m ima.Comparison
			if json.Unmarshal(encode(facts["replay"]), &r) != nil || json.Unmarshal(encode(facts["measurement"]), &m) != nil || !m.Exact || m.Boot != "match" || facts["snapshot_reference_match"] != true || facts["vcek_correspondence"] != true || r.Status != c.status || r.Match != (c.status == "match") || (*app.Status == ear.TrustTierAffirming) != r.Match {
				t.Fatalf("replay status %s, native %v", r.Status, *app.Status)
			}
		})
	}
}

func TestStrictIntegrity(t *testing.T) {
	for _, caseName := range []string{"hwid", "masked", "lower", "higher", "missing", "malformed", "provisional", "wrong_bank", "algorithm", "template", "truncated", "minimum_tcb"} {
		t.Run(caseName, func(t *testing.T) {
			fixture := strictFixture{report: caseName}
			bank := tpm2.AlgSHA256
			if caseName == "wrong_bank" {
				bank = tpm2.AlgSHA1
			}
			if caseName == "minimum_tcb" {
				fixture.floor = 3
			}
			app, facts := strictAppraisal(t, fixture, func(e *azurehcl.SnapshotEvidence) {
				switch caseName {
				case "algorithm":
					e.IMA[1].Algorithm = "sha1"
				case "template":
					e.IMA[1].Template = "ima-sig"
				case "truncated":
					e.IMA[1].FileHash = e.IMA[1].FileHash[:62]
				}
			}, bank)
			if *app.Status != ear.TrustTierContraindicated {
				t.Fatalf("native status %v", *app.Status)
			}
			if (facts["vcek_correspondence"] == true) != (caseName == "minimum_tcb") {
				t.Fatal("correspondence prerequisite")
			}
		})
	}
}
