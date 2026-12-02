package veraison

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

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
	e, err := NewWithLogger(signer, configFixture(t, 0), logger)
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
	if !bytes.Contains(logs.Bytes(), []byte(`"kind":"internal"`)) {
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
	source := filepath.Join(module, ".deps/services")
	directory := t.TempDir()
	mod := "module consumer\n\ngo 1.26.11\n\nrequire github.com/jandigitrust/confido/hosted/veraison v0.0.0\n\nreplace github.com/jandigitrust/confido/hosted/veraison => " + filepath.ToSlash(module) + "\nreplace github.com/veraison/services => " + filepath.ToSlash(source) + "\n"
	if os.WriteFile(filepath.Join(directory, "go.mod"), []byte(mod), 0600) != nil || os.WriteFile(filepath.Join(directory, "main.go"), []byte("package main\nimport v \"github.com/jandigitrust/confido/hosted/veraison\"\nfunc main(){_ = v.QuietUpstreamLogging(); _,_ = v.New(nil,nil)}\n"), 0600) != nil {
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
