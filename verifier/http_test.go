package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"github.com/jandigitrust/confido/internal/httpapi"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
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

func TestHTTPContract(t *testing.T) {
	e := testEngine(t, 0)
	h, err := httpapi.NewHTTPHandler(e, 1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server, client := tlsHost(t, h)
	if response, err := server.Client().Get(server.URL + "/v3/selection"); err == nil {
		response.Body.Close()
		t.Fatal("unauthorized caller")
	}
	for _, tc := range []struct {
		method, path, media string
		body                []byte
		status              int
	}{
		{"GET", "/v3/selection", "", nil, 200},
		{"POST", "/v3/appraise", "application/json", encode(requestFixture(t, e)), 200},
		{"POST", "/v2/verify", "application/json", []byte("{}"), 410},
		{"POST", "/v1/configuration/validate", "application/json", []byte("{}"), 410},
		{"GET", "/v3/appraise", "application/json", nil, 405},
		{"POST", "/v3/appraise", "text/plain", nil, 415},
		{"POST", "/v3/appraise", "application/json", []byte("null"), 400},
		{"POST", "/v3/appraise", "application/json", []byte("PRIVATE_INVALID_INPUT"), 400},
		{"POST", "/v3/appraise", "application/json", bytes.Repeat([]byte{' '}, MaxBundle+1), 413},
	} {
		request, _ := http.NewRequest(tc.method, server.URL+tc.path, bytes.NewReader(tc.body))
		request.Header.Set("Content-Type", tc.media)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("HTTP request")
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, MaxBundle+1))
		response.Body.Close()
		if err != nil || response.StatusCode != tc.status || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("HTTP contract", tc.path, response.StatusCode)
		}
		if bytes.Equal(tc.body, []byte("null")) && !bytes.Contains(body, []byte(`"kind":"invalid_input"`)) {
			t.Fatal("null classification")
		}
		if tc.status != 200 && bytes.Contains(body, []byte("PRIVATE")) {
			t.Fatal("unsafe error")
		}
	}
	for i := 0; i < cap(e.slots); i++ {
		e.slots <- struct{}{}
	}
	response, err := client.Post(server.URL+"/v3/appraise", "application/json", bytes.NewReader(encode(requestFixture(t, e))))
	if err != nil {
		t.Fatal("capacity request")
	}
	response.Body.Close()
	for i := 0; i < cap(e.slots); i++ {
		<-e.slots
	}
	if response.StatusCode != 503 {
		t.Fatal("capacity budget")
	}
}

func TestHTTPBodyReadDeadline(t *testing.T) {
	e := testEngine(t, 0)
	h, _ := httpapi.NewHTTPHandler(e, 1, 150*time.Millisecond)
	server, client := tlsHost(t, h)
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	request, err := http.NewRequest("POST", server.URL+"/v3/appraise", reader)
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
}
