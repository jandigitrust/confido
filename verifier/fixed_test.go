package verifier

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/material"
	fixed "github.com/jandigitrust/confido/internal/policy"
	"github.com/veraison/services/policy"
)

func TestFixedSelections(t *testing.T) {
	for _, tc := range []struct {
		version       int
		model, digest string
	}{
		{3, MeasuredModel, "892bb5920e3f5ff94b36686b71a1943716cfd2de7cdd03f601dd39e45232184d"},
		{4, StrictModel, "62722591d581217fc6532c102668cb6b569e5e545c7b1ef0d9dd74a192c5d72e"},
	} {
		c, err := contracts.Select(tc.version, tc.model, []string{"exact_manifest"})
		if err != nil {
			t.Fatal(err)
		}
		rules, err := fixed.Render(c.PolicyModule, fixed.Parameters{})
		if err != nil || contracts.Digest([]byte(rules)) != tc.digest {
			t.Fatal("qualified policy changed", tc.model)
		}
	}
	cfg := configFixture(t, 0)
	var admission Configuration
	if json.Unmarshal(cfg, &admission) != nil {
		t.Fatal("fixture configuration")
	}
	for _, provider := range []string{"future_provider", "ima_content_replay", "protected_ak"} {
		admission.RequiredProviders = []string{provider}
		if _, err := New(testSigner(t), encode(admission)); err == nil || err.Error() != fail("unsupported_provider").Error() {
			t.Fatal("unavailable provider", provider, err)
		}
	}
	e := testEngine(t, 0)
	req := requestFixture(t, e)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.Verify(ctx, encode(req)); err == nil || err.Error() != fail("cancelled").Error() {
		t.Fatal("cancelled request")
	}
	ctx, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	if _, err := e.Verify(ctx, encode(req)); err == nil || err.Error() != fail("deadline").Error() {
		t.Fatal("expired request")
	}
	if err := e.policies.Store.DeactivateAll(policy.PolicyKey{TenantId: material.Tenant, Scheme: material.Scheme, Name: "opa"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Verify(t.Context(), encode(req)); err == nil || err.Error() != internal().Error() {
		t.Fatal("inactive policy")
	}
}
