package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/ear"
	"github.com/veraison/services/vts/earsigner"
)

// TestInstalledService builds and runs the actual executable outside the source
// checkout with no worker and operator-owned TLS/EAR files.
func TestInstalledService(t *testing.T) {
	directory := t.TempDir()
	binary := filepath.Join(directory, "confido-verifier")
	if installed := os.Getenv("CONFIDO_SNAPSHOT_SERVICE"); installed != "" {
		binary = installed
	} else {
		build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-o", binary, "../cmd/confido-verifier")
		if build.Run() != nil {
			t.Fatal("service executable build failed")
		}
	}
	// Reuse the test HTTPS authority/caller, retaining all keys in the private
	// test directory. No key bytes, responses or Evidence enter process argv.
	authority, client := tlsHost(t, http.NotFoundHandler())
	serverCertificate := authority.TLS.Certificates[0]
	clientCertificate := client.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
	authority.Close()
	serverKey, err := x509.MarshalPKCS8PrivateKey(serverCertificate.PrivateKey)
	if err != nil {
		t.Fatal("test TLS key serialization failed")
	}
	_, earPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("test EAR key generation failed")
	}
	earJWK, err := jwk.Import(earPrivate)
	if err != nil {
		t.Fatal("test EAR JWK failed")
	}
	earBytes, err := json.Marshal(earJWK)
	if err != nil {
		t.Fatal("test EAR serialization failed")
	}
	files := map[string][]byte{
		"server.crt":     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCertificate.Certificate[0]}),
		"server.key":     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKey}),
		"client-ca.crt":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCertificate.Certificate[0]}),
		"ear.jwk":        earBytes,
		"admission.json": configFixture(t, 0),
	}
	for name, data := range files {
		if os.WriteFile(filepath.Join(directory, name), data, 0600) != nil {
			t.Fatal("test operator file creation failed")
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("test port allocation failed")
	}
	address := listener.Addr().String()
	_ = listener.Close()
	command := exec.Command(binary, "-listen", address,
		"-tls-cert", filepath.Join(directory, "server.crt"), "-tls-key", filepath.Join(directory, "server.key"),
		"-client-ca", filepath.Join(directory, "client-ca.crt"), "-ear-key", filepath.Join(directory, "ear.jwk"), "-config", filepath.Join(directory, "admission.json"))
	command.Dir = directory
	command.Env = append(os.Environ(), "PATH=/no-worker-executables")
	if command.Start() != nil {
		t.Fatal("installed service start failed")
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	t.Cleanup(func() { _ = command.Process.Kill() })
	signer := &earsigner.JWT{}
	if signer.Init(earsigner.Cfg{Alg: "EdDSA"}, earBytes) != nil {
		t.Fatal("signer")
	}
	engine, err := New(signer, configFixture(t, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	request := encode(requestFixture(t, engine))
	deadline := time.Now().Add(10 * time.Second)
	for {
		response, err := client.Post("https://"+address+"/v3/appraise", "application/json", bytes.NewReader(request))
		if err == nil {
			body, readErr := io.ReadAll(io.LimitReader(response.Body, MaxBundle+1))
			_ = response.Body.Close()
			var result ear.AttestationResult
			alg, pub, _ := signer.GetEARSigningPublicKey()
			if response.StatusCode != 200 || readErr != nil || result.Verify(body, alg, pub) != nil || *result.Submods["SEVSNP"].Status != ear.TrustTierAffirming {
				t.Fatal("installed service changed the appraisal")
			}
			break
		}
		select {
		case <-done:
			t.Fatal("installed service exited before readiness")
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("installed service did not become ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Hold a request body after the server sends 100 Continue. SIGTERM must
	// close the listener while preserving this already admitted request context.
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	pending, _ := http.NewRequest("POST", "https://"+address+"/v3/appraise", reader)
	pending.Header.Set("Content-Type", "application/json")
	pending.Header.Set("Expect", "100-continue")
	admitted := make(chan struct{})
	pending = pending.WithContext(httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{Got100Continue: func() { close(admitted) }}))
	responseDone := make(chan error, 1)
	go func() {
		response, err := client.Do(pending)
		if err != nil {
			responseDone <- err
			return
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err == nil && response.StatusCode != 200 {
			err = internal()
		}
		alg, pub, _ := signer.GetEARSigningPublicKey()
		var result ear.AttestationResult
		if err == nil {
			err = result.Verify(raw, alg, pub)
		}
		responseDone <- err
	}()
	select {
	case <-admitted:
	case <-time.After(3 * time.Second):
		t.Fatal("inflight request admission")
	}
	if command.Process.Signal(syscall.SIGTERM) != nil {
		t.Fatal("installed service termination failed")
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err != nil {
			break
		}
		connection.Close()
		if time.Now().After(deadline) {
			t.Fatal("shutdown listener stayed open")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := writer.Write(request); err != nil {
		t.Fatal("draining body")
	}
	writer.Close()
	select {
	case err := <-responseDone:
		if err != nil {
			t.Fatal("shutdown cancelled admitted appraisal")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("inflight appraisal did not drain")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("installed service did not drain cleanly")
		}
	case <-time.After(7 * time.Second):
		t.Fatal("installed service exceeded shutdown budget")
	}
}
