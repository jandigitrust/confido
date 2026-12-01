package veraison

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// tlsHost exercises real HTTPS and client-certificate verification. Test keys
// are generated in memory and never written to logs, fixtures or reports.
func tlsHost(t *testing.T, h http.Handler) (*httptest.Server, *http.Client) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("test key failed")
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-client"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, private)
	if err != nil {
		t.Fatal("test certificate failed")
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("test certificate parse failed")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	server := httptest.NewUnstartedServer(h)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(transport.CloseIdleConnections)
	return server, client
}

func httpCall(t *testing.T, client *http.Client, method, url, contentType string, input []byte) (int, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, url, bytes.NewReader(input))
	if err != nil {
		t.Fatal("HTTP request creation failed")
	}
	request.Header.Set("Content-Type", contentType)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("authenticated HTTPS request failed")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxPayload+1))
	if err != nil {
		t.Fatal("HTTP response read failed")
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("missing sensitive-response cache control")
	}
	return response.StatusCode, body
}

func TestMutuallyAuthenticatedHTTPContract(t *testing.T) {
	e := newTestEngine(t)
	h, err := NewHTTPHandler(e, 2, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server, client := tlsHost(t, h)
	if response, err := server.Client().Post(server.URL+"/v2/verify", "application/json", bytes.NewReader(fixture(t))); err == nil {
		response.Body.Close()
		t.Fatal("service accepted a client without a certificate")
	}
	positive := fixture(t)
	negative := mutation(t, func(v map[string]any) {
		v["context"].(map[string]any)["expected_nonce_base64"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
	})
	for _, input := range [][]byte{positive, negative} {
		status, payload := httpCall(t, client, "POST", server.URL+"/v2/verify", "application/json", input)
		want, err := e.bridge.invoke(t.Context(), "verify", input)
		if status != 200 || err != nil || !bytes.Equal(payload, want) {
			t.Fatal("HTTP changed a completed appraisal")
		}
	}
	for _, tc := range []struct {
		name   string
		input  []byte
		status int
		kind   string
	}{
		{"malformed", []byte("PRIVATE_BAD_INPUT"), 400, "invalid_input"},
		{"policy", mutation(t, func(v map[string]any) { v["policy"] = base64.StdEncoding.EncodeToString([]byte("PRIVATE_BAD_POLICY")) }), 400, "invalid_policy"},
		{"version", mutation(t, func(v map[string]any) { v["schema_version"] = float64(99) }), 422, "unsupported_version"},
		{"limit", bytes.Repeat([]byte{' '}, MaxBundle+1), 413, "resource_limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := httpCall(t, client, "POST", server.URL+"/v2/verify", "application/json", tc.input)
			var failure Failure
			if json.Unmarshal(body, &failure) != nil || status != tc.status || failure.Kind != tc.kind || bytes.Contains(body, []byte("PRIVATE")) {
				t.Fatal("HTTP invocation error mapping changed")
			}
		})
	}
	if status, _ := httpCall(t, client, "GET", server.URL+"/v2/verify", "application/json", nil); status != 405 {
		t.Fatal("unsupported HTTP method accepted")
	}
	if status, _ := httpCall(t, client, "POST", server.URL+"/v2/verify", "text/plain", positive); status != 415 {
		t.Fatal("unsupported media type accepted")
	}
	config, err := os.ReadFile("../../verifier/tests/fixtures/sdk-prepared-configuration.json")
	if err != nil {
		t.Fatal(err)
	}
	if status, body := httpCall(t, client, "POST", server.URL+"/v1/configuration/validate", "application/json", config); status != 204 || len(body) != 0 {
		t.Fatal("prepared configuration did not validate early")
	}
	h.slots <- struct{}{}
	h.slots <- struct{}{}
	if status, _ := httpCall(t, client, "POST", server.URL+"/v2/verify", "application/json", positive); status != 503 {
		t.Fatal("service exceeded concurrency budget")
	}
	<-h.slots
	<-h.slots
	e.bridge.path = filepath.Join(t.TempDir(), "missing-bridge")
	status, body := httpCall(t, client, "POST", server.URL+"/v2/verify", "application/json", positive)
	if status != 500 || !bytes.Contains(body, []byte(`"kind":"internal"`)) || bytes.Contains(body, []byte(`"status"`)) {
		t.Fatal("service failure became an appraisal or fallback")
	}
}

func TestHTTPDeadlineDoesNotFallback(t *testing.T) {
	e := newTestEngine(t)
	path := filepath.Join(t.TempDir(), "bridge")
	script := "#!/usr/bin/env python3\nimport sys,time\nsys.stdin.buffer.read()\nif sys.argv[1]=='validate-request':\n print('{\"bridge_version\":1,\"payload_base64\":\"\"}')\nelse:\n time.sleep(30)\n"
	if os.WriteFile(path, []byte(script), 0700) != nil {
		t.Fatal("cannot write bridge fixture")
	}
	e.bridge.path = path
	h, _ := NewHTTPHandler(e, 1, 150*time.Millisecond)
	server, client := tlsHost(t, h)
	status, body := httpCall(t, client, "POST", server.URL+"/v2/verify", "application/json", fixture(t))
	if status != 504 || !bytes.Contains(body, []byte(`"kind":"internal"`)) {
		t.Fatal("deadline returned a completed appraisal")
	}
	if len(e.store.active) != 0 {
		t.Fatal("timed-out request retained material")
	}
}

func TestHTTPBodyReadDeadline(t *testing.T) {
	e := newTestEngine(t)
	h, _ := NewHTTPHandler(e, 1, 150*time.Millisecond)
	server, client := tlsHost(t, h)
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	request, err := http.NewRequest("POST", server.URL+"/v2/verify", reader)
	if err != nil {
		t.Fatal("request creation failed")
	}
	request.Header.Set("Content-Type", "application/json")
	go func() { _, _ = writer.Write([]byte("{")) }()
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("body read deadline did not produce a classified response")
	}
	defer response.Body.Close()
	if response.StatusCode != 504 {
		t.Fatal("body read exceeded the request deadline")
	}
	if len(e.store.active) != 0 {
		t.Fatal("incomplete body admitted a request")
	}
}
