package verifier

import (
	"encoding/binary"
	"encoding/json"
	"sync"
	"testing"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/profiles/azurehcl"
	"github.com/veraison/corim/corim"
	"github.com/veraison/ear"
)

// These deliberately small floors belong only to the generated synthetic ARK.
// They are not a recommended hardware baseline or a live Azure qualification.
func platformRequirements() *PlatformPolicy {
	return &PlatformPolicy{
		UpdatePolicy:               "committed-only",
		MinimumCurrentTCB:          &TCB{4, 0, 0, 0},
		MinimumCommittedTCB:        &TCB{4, 0, 0, 0},
		MinimumLaunchTCB:           &TCB{1, 0, 0, 0},
		RequiredCurrentMitigations: []uint32{},
		RequiredLaunchMitigations:  []uint32{},
	}
}

// Previously valid public literals must still compile and encode identically.
// In particular, schema 5 must not add a third field to the legacy Model type.
func TestLegacyGoAdmissionLiterals(t *testing.T) {
	minimum := uint32(0)
	model := Model{ModelID, &minimum}
	cfg := Configuration{nil, 1, []byte{1}, model}
	want := `{"schema_version":1,"corim":"AQ==","model":{"id":"snp-baseline/1","minimum_guest_svn":0}}`
	if string(encode(cfg)) != want {
		t.Fatal("legacy Go admission encoding changed")
	}
}

func platformFixture(t *testing.T, requirements *PlatformPolicy, fixture strictFixture) ([]byte, azurehcl.SnapshotEvidence, []byte) {
	t.Helper()
	raw, ev, nonce := signFixture(t, true, nil, tpm2.AlgSHA256, &fixture)
	var cfg PlatformConfiguration
	if contracts.Decode(raw, &cfg) != nil {
		t.Fatal("configuration fixture")
	}
	cfg.SchemaVersion, cfg.Model.ID, cfg.Model.Platform = 5, PlatformModel, requirements
	var rim corim.UnsignedCorim
	if rim.FromCBOR(cfg.CoRIM) != nil {
		t.Fatal("reference fixture")
	}
	rim.Profile, _ = corim.NewProfileFromString(azurehcl.ReferenceProfile(PlatformContext))
	var err error
	cfg.CoRIM, err = rim.ToCBOR()
	if err != nil {
		t.Fatal("reference encoding")
	}
	ev.Profile = PlatformProfile
	return encode(cfg), ev, nonce
}

func v5Mitigations(raw []byte) {
	binary.LittleEndian.PutUint32(raw, 5)
	raw[0x188], raw[0x189], raw[0x18a] = 25, 1, 1 // Milan-B1.
	binary.LittleEndian.PutUint64(raw[0x1f8:], uint64(1)<<63|uint64(1)<<6)
	binary.LittleEndian.PutUint64(raw[0x200:], uint64(1)<<63|uint64(1)<<6)
}

func TestPlatformPolicyAppraisal(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		policy                func(*PlatformPolicy)
		report                func([]byte)
		changeEvidence        func(*azurehcl.SnapshotEvidence)
		corrupt               func(*azurehcl.SnapshotEvidence)
		floor                 uint64
		affirm, authenticated bool
	}{
		{name: "committed-v2", affirm: true, authenticated: true},
		{name: "allow-update", policy: func(p *PlatformPolicy) { p.UpdatePolicy = "allow-provisional" }, report: func(r []byte) { r[56]++ }, affirm: true, authenticated: true},
		{name: "committed-only-update", report: func(r []byte) { r[56]++ }, authenticated: true},
		{name: "firmware-build-update", policy: func(p *PlatformPolicy) { p.UpdatePolicy = "allow-provisional" }, report: func(r []byte) { r[0x1e8] = r[0x1ec] + 1 }, affirm: true, authenticated: true},
		{name: "committed-only-build", report: func(r []byte) { r[0x1e8] = r[0x1ec] + 1 }, authenticated: true},
		{name: "minimum-current", policy: func(p *PlatformPolicy) { p.MinimumCurrentTCB[0]++ }, authenticated: true},
		{name: "minimum-committed", policy: func(p *PlatformPolicy) { p.MinimumCommittedTCB[0]++ }, authenticated: true},
		{name: "minimum-launch", policy: func(p *PlatformPolicy) { p.MinimumLaunchTCB[0]++ }, authenticated: true},
		{name: "minimum-reported", floor: 3, authenticated: true},
		{name: "componentwise-snp", policy: func(p *PlatformPolicy) { *p.MinimumCurrentTCB = TCB{0, 0, 1, 0} }, authenticated: true},
		{name: "v5-high-mitigation-bit", report: v5Mitigations, policy: func(p *PlatformPolicy) {
			p.RequiredCurrentMitigations = []uint32{63, 6}
			p.RequiredLaunchMitigations = []uint32{63}
		}, affirm: true, authenticated: true},
		{name: "missing-current-mitigation", report: v5Mitigations, policy: func(p *PlatformPolicy) { p.RequiredCurrentMitigations = []uint32{7} }, authenticated: true},
		{name: "missing-launch-mitigation", report: v5Mitigations, policy: func(p *PlatformPolicy) { p.RequiredLaunchMitigations = []uint32{7} }, authenticated: true},
		{name: "v2-unavailable-mitigations", policy: func(p *PlatformPolicy) { p.RequiredCurrentMitigations = []uint32{6} }, authenticated: true},
		{name: "invalid-update-relationship", policy: func(p *PlatformPolicy) { p.UpdatePolicy = "allow-provisional" }, report: func(r []byte) { r[480]++ }},
		{name: "invalid-firmware-relationship", policy: func(p *PlatformPolicy) { p.UpdatePolicy = "allow-provisional" }, report: func(r []byte) { r[0x1ec] = r[0x1e8] + 1 }},
		{name: "tampered-snp", corrupt: func(e *azurehcl.SnapshotEvidence) { e.HCL[32+672] ^= 1 }},
		{name: "tampered-mitigation", report: v5Mitigations, corrupt: func(e *azurehcl.SnapshotEvidence) { e.HCL[32+0x200] ^= 1 }},
		{name: "tampered-quote", corrupt: func(e *azurehcl.SnapshotEvidence) { e.Signature[0] ^= 1 }},
		{name: "vcek-hwid-mismatch", report: func(r []byte) { r[416]++ }},
		{name: "vcek-reported-mismatch", report: func(r []byte) { r[384]++ }},
		{name: "replay-still-required", changeEvidence: func(e *azurehcl.SnapshotEvidence) { e.IMA[1].FileHash = contracts.Digest([]byte("different content")) }, authenticated: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := platformRequirements()
			if tc.policy != nil {
				tc.policy(p)
			}
			cfg, ev, nonce := platformFixture(t, p, strictFixture{changeReport: tc.report, floor: tc.floor, changeEvidence: tc.changeEvidence, isolateReplay: tc.changeEvidence != nil})
			if tc.corrupt != nil {
				tc.corrupt(&ev)
			}
			e, err := New(testSigner(t), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			app := verifyEAR(t, e, Request{4, PlatformContext, nonce, encode(ev), e.materialSHA256, e.modelSHA256}).Submods["SEVSNP"]
			if (*app.Status == ear.TrustTierAffirming) != tc.affirm || (!tc.affirm && *app.Status != ear.TrustTierContraindicated) {
				t.Fatalf("unexpected native outcome %v", *app.Status)
			}
			var facts map[string]any
			if app.VeraisonAnnotatedEvidence != nil {
				_ = json.Unmarshal(encode((*app.VeraisonAnnotatedEvidence)["confido_authenticated_v1"]), &facts)
			}
			if (facts["platform"] != nil) != tc.authenticated {
				t.Fatal("platform facts prerequisite")
			}
			if tc.authenticated && facts["vcek_correspondence"] != true {
				t.Fatal("missing correspondence")
			}
			if tc.affirm {
				var replay struct {
					Match bool `json:"match"`
				}
				if json.Unmarshal(encode(facts["replay"]), &replay) != nil || !replay.Match {
					t.Fatal("replay prerequisite")
				}
			}
		})
	}
}

func TestPlatformAdmissionAndIdentity(t *testing.T) {
	cfg, _, _ := platformFixture(t, platformRequirements(), strictFixture{})
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"missing-policy", func(m map[string]any) { delete(m["model"].(map[string]any), "platform") }},
		{"unknown-mode", func(p map[string]any) { p["update_policy"] = "ignore" }},
		{"short-tuple", func(p map[string]any) { p["minimum_launch_tcb"] = []int{1, 0, 0} }},
		{"long-tuple", func(p map[string]any) { p["minimum_launch_tcb"] = []int{1, 0, 0, 0, 0} }},
		{"large-component", func(p map[string]any) { p["minimum_launch_tcb"] = []int{256, 0, 0, 0} }},
		{"negative-component", func(p map[string]any) { p["minimum_launch_tcb"] = []int{-1, 0, 0, 0} }},
		{"tuple-string", func(p map[string]any) { p["minimum_launch_tcb"] = "AQAAAA==" }},
		{"null-floor", func(p map[string]any) { p["minimum_launch_tcb"] = nil }},
		{"null-component", func(p map[string]any) { p["minimum_launch_tcb"] = []any{1, nil, 0, 0} }},
		{"missing-floor", func(p map[string]any) { delete(p, "minimum_launch_tcb") }},
		{"missing-bits", func(p map[string]any) { delete(p, "required_current_mitigations") }},
		{"null-bits", func(p map[string]any) { p["required_current_mitigations"] = nil }},
		{"null-bit", func(p map[string]any) { p["required_current_mitigations"] = []any{nil} }},
		{"duplicate-bit", func(p map[string]any) { p["required_current_mitigations"] = []int{1, 1} }},
		{"large-bit", func(p map[string]any) { p["required_current_mitigations"] = []int{64} }},
		{"unknown-field", func(p map[string]any) { p["skip_signature"] = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m map[string]any
			json.Unmarshal(cfg, &m)
			if tc.name == "missing-policy" {
				tc.change(m)
			} else {
				tc.change(m["model"].(map[string]any)["platform"].(map[string]any))
			}
			if e, err := New(testSigner(t), encode(m)); err == nil {
				e.Close()
				t.Fatal("invalid requirements admitted")
			}
		})
	}
	base, err := New(testSigner(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	for _, change := range []func(*PlatformPolicy){
		func(p *PlatformPolicy) { p.UpdatePolicy = "allow-provisional" },
		func(p *PlatformPolicy) { p.MinimumCurrentTCB[0]++ },
		func(p *PlatformPolicy) { p.MinimumCommittedTCB[0]++ },
		func(p *PlatformPolicy) { p.MinimumLaunchTCB[0]++ },
		func(p *PlatformPolicy) { p.RequiredCurrentMitigations = []uint32{63} },
		func(p *PlatformPolicy) { p.RequiredLaunchMitigations = []uint32{63} },
	} {
		var c PlatformConfiguration
		contracts.Decode(cfg, &c)
		change(c.Model.Platform)
		e, err := New(testSigner(t), encode(c))
		if err != nil {
			t.Fatal(err)
		}
		if e.modelSHA256 == base.modelSHA256 || e.materialSHA256 != base.materialSHA256 {
			t.Fatal("platform policy identity")
		}
		e.Close()
	}
	var old PlatformConfiguration
	contracts.Decode(cfg, &old)
	old.SchemaVersion, old.Model.ID = 4, StrictModel
	if e, err := New(testSigner(t), encode(old)); err == nil {
		e.Close()
		t.Fatal("/4 policy admitted under /3")
	}
}

// Each engine owns its admitted model even for identical evidence and material.
// Exercise opposite update decisions concurrently through original signed EAR.
func TestPlatformPolicyIsolation(t *testing.T) {
	cfg, ev, nonce := platformFixture(t, platformRequirements(), strictFixture{changeReport: func(raw []byte) { raw[56]++ }})
	strict, err := New(testSigner(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer strict.Close()
	var allowed PlatformConfiguration
	if contracts.Decode(cfg, &allowed) != nil {
		t.Fatal("fixture")
	}
	allowed.Model.Platform.UpdatePolicy = "allow-provisional"
	updates, err := New(testSigner(t), encode(allowed))
	if err != nil {
		t.Fatal(err)
	}
	defer updates.Close()
	request := Request{4, PlatformContext, nonce, encode(ev), strict.materialSHA256, strict.modelSHA256}
	if raw, err := updates.Verify(t.Context(), encode(request)); err == nil || len(raw) != 0 {
		t.Fatal("mismatched policy selection accepted")
	}
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			e, want := strict, ear.TrustTierContraindicated
			if i%2 != 0 {
				e, want = updates, ear.TrustTierAffirming
			}
			r := request
			r.ModelSHA256 = e.modelSHA256
			app := verifyEAR(t, e, r).Submods["SEVSNP"]
			if *app.Status != want {
				t.Error("another engine's platform policy applied")
			}
			var association struct {
				Model string `json:"model_sha256"`
			}
			if app.VeraisonAnnotatedEvidence == nil || json.Unmarshal(encode((*app.VeraisonAnnotatedEvidence)["confido-native-v4"]), &association) != nil || association.Model != e.modelSHA256 {
				t.Error("wrong signed policy identity")
			}
		}(i)
	}
	group.Wait()
}
