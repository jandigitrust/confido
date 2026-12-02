package verifier

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/services/vts/earsigner"
)

type cancellationSigner struct {
	earsigner.IEarSigner
	cancel context.CancelFunc
}

func (s *cancellationSigner) GetEARSigningPublicKey() (jwa.KeyAlgorithm, jwk.Key, error) {
	if s.cancel != nil {
		s.cancel()
	}
	return s.IEarSigner.GetEARSigningPublicKey()
}
func TestLateCancellationAndSafeDiagnostics(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	signer := &cancellationSigner{IEarSigner: testSigner(t)}
	e, err := NewWithOptions(signer, configFixture(t, 0), Options{Concurrency: DefaultConcurrency, Timeout: 30 * time.Second, Diagnostics: logger})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	signer.cancel = cancel
	raw, err := e.Verify(ctx, encode(requestFixture(t, e)))
	if err == nil || len(raw) != 0 {
		t.Fatal("late cancellation returned a completed EAR")
	}
	if !bytes.Contains(logs.Bytes(), []byte(`"kind":"cancelled"`)) {
		t.Fatal("missing safe operational category")
	}
	if bytes.Contains(logs.Bytes(), []byte("evidence")) || bytes.Contains(logs.Bytes(), []byte("eyJ")) {
		t.Fatal("payload in diagnostics")
	}
}
func TestRuntimeInitializationRequired(t *testing.T) {
	loggingReady.Store(false)
	defer loggingReady.Store(true)
	if _, err := New(nil, nil); err == nil || err.Error() != fail("not_initialized").Error() {
		t.Fatal("uninitialized engine admitted")
	}
}
func TestDownstreamGoConsumer(t *testing.T) {
	module, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	module = filepath.Dir(module)
	query := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/veraison/services")
	query.Dir = module
	located, err := query.Output()
	if err != nil {
		t.Fatal("resolved Services source")
	}
	source := strings.TrimSpace(string(located))
	directory := t.TempDir()
	mod := "module consumer\n\ngo 1.26.11\n\nrequire github.com/jandigitrust/confido v0.0.0\n\nreplace github.com/jandigitrust/confido => " + filepath.ToSlash(module) + "\nreplace github.com/veraison/services => " + filepath.ToSlash(source) + "\n"
	if os.WriteFile(filepath.Join(directory, "go.mod"), []byte(mod), 0600) != nil || os.WriteFile(filepath.Join(directory, "main.go"), []byte("package main\nimport v \"github.com/jandigitrust/confido/verifier\"\nfunc main(){v.InitializeRuntime(); _,_ = v.New(nil,nil)}\n"), 0600) != nil {
		t.Fatal("consumer files")
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-mod=mod", ".")
	cmd.Dir = directory
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if output, err := cmd.CombinedOutput(); err != nil {
		// This subprocess only builds a fixed consumer and public module graph.
		t.Fatalf("downstream consumer build failed: %s", output)
	}
}
