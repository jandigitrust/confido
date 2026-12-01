package veraison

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
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

// TestInstalledService builds and runs the actual executable outside the source
// checkout with separately installed bridge and operator-owned TLS/EAR files.
func TestInstalledService(t *testing.T) {
	directory := t.TempDir()
	binary := filepath.Join(directory, "confido-hosted")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-o", binary, "./cmd/confido-hosted")
	if build.Run() != nil {
		t.Fatal("service executable build failed")
	}
	bridgeFile, err := os.Open(bridgePath(t))
	if err != nil {
		t.Fatal("bridge install read failed")
	}
	defer bridgeFile.Close()
	installedBridge := filepath.Join(directory, "confido-veraison-bridge")
	output, err := os.OpenFile(installedBridge, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		t.Fatal("bridge install create failed")
	}
	_, copyErr := io.Copy(output, bridgeFile)
	closeErr := output.Close()
	if copyErr != nil || closeErr != nil {
		t.Fatal("bridge install failed")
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
		"server.crt":    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCertificate.Certificate[0]}),
		"server.key":    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKey}),
		"client-ca.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCertificate.Certificate[0]}),
		"ear.jwk":       earBytes,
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
	command := exec.Command(binary, "-listen", address, "-bridge", installedBridge,
		"-tls-cert", filepath.Join(directory, "server.crt"), "-tls-key", filepath.Join(directory, "server.key"),
		"-client-ca", filepath.Join(directory, "client-ca.crt"), "-ear-key", filepath.Join(directory, "ear.jwk"))
	if command.Start() != nil {
		t.Fatal("installed service start failed")
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	t.Cleanup(func() { _ = command.Process.Kill() })
	want, err := (&processBridge{path: installedBridge}).invoke(t.Context(), "verify", fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		response, err := client.Post("https://"+address+"/v2/verify", "application/json", bytes.NewReader(fixture(t)))
		if err == nil {
			body, readErr := io.ReadAll(io.LimitReader(response.Body, maxPayload+1))
			_ = response.Body.Close()
			if response.StatusCode != 200 || readErr != nil || !bytes.Equal(body, want) {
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
	if command.Process.Signal(syscall.SIGTERM) != nil {
		t.Fatal("installed service termination failed")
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
