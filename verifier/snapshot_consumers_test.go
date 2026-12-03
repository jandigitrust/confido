package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/internal/httpapi"
	"github.com/jandigitrust/confido/internal/profiles/azurehcl"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/services/vts/earsigner"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// Mandatory in scripts/check_snapshot.py, separate from the Go-only SNP suite.
func TestSnapshotRustAdmission(t *testing.T) {
	cli := os.Getenv("CONFIDO_SNAPSHOT_CLI")
	if cli == "" {
		t.Skip("run scripts/check_snapshot.py for cross-runtime acceptance")
	}
	cfg, ev, nonce := snapshotFixture(t)
	signer := testSigner(t)
	engine, err := New(signer, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	request := Request{4, SnapshotContext, nonce, encode(ev), engine.materialSHA256, engine.modelSHA256}
	rawRequest := encode(request)
	token, err := engine.Verify(t.Context(), rawRequest)
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := signer.GetEARSigningPublicKey()
	var pub ed25519.PublicKey
	if jwk.Export(key, &pub) != nil {
		t.Fatal("key export")
	}
	expected := map[string]any{"context": engine.context, "profile": ev.Profile, "nonce": base64.URLEncoding.EncodeToString(nonce), "request_sha256": contracts.Digest(rawRequest), "evidence_sha256": contracts.Digest(request.Evidence), "material_sha256": engine.materialSHA256, "model_sha256": engine.modelSHA256, "not_before": time.Now().Unix() - 60, "not_after": time.Now().Unix() + 60}
	dir := t.TempDir()
	for name, data := range map[string][]byte{"token": token, "key": pub, "expectation": encode(expected)} {
		if os.WriteFile(filepath.Join(dir, name), data, 0600) != nil {
			t.Fatal("fixture install")
		}
	}
	call := func() ([]byte, error) {
		command := exec.CommandContext(t.Context(), cli, "admit", filepath.Join(dir, "token"), filepath.Join(dir, "key"), filepath.Join(dir, "expectation"))
		command.Dir = dir
		return command.Output()
	}
	out, err := call()
	if err != nil {
		t.Fatal("Rust rejected original Go EAR")
	}
	var admitted map[string]json.RawMessage
	if json.Unmarshal(out, &admitted) != nil {
		t.Fatal("Rust result mapping")
	}
	if consumerOutcome(t, out) != "affirming" {
		t.Fatal("Rust changed the positive native outcome")
	}
	// A real native policy negative remains an authenticated applicable EAR.
	badCfg := cfg
	var configuration Configuration
	contracts.Decode(badCfg, &configuration)
	min := uint32(0xffffffff)
	configuration.Model.MinimumGuestSVN = &min
	negative, err := New(signer, encode(configuration))
	if err != nil {
		t.Fatal(err)
	}
	defer negative.Close()
	request.ModelSHA256 = negative.modelSHA256
	rawRequest = encode(request)
	token, err = negative.Verify(t.Context(), rawRequest)
	if err != nil {
		t.Fatal(err)
	}
	expected["request_sha256"] = contracts.Digest(rawRequest)
	expected["model_sha256"] = negative.modelSHA256
	os.WriteFile(filepath.Join(dir, "token"), token, 0600)
	os.WriteFile(filepath.Join(dir, "expectation"), encode(expected), 0600)
	if out, err = call(); err != nil {
		t.Fatal("Rust rejected valid native negative")
	}
	if consumerOutcome(t, out) != "contraindicated" {
		t.Fatal("Rust changed the negative native outcome")
	}
	expected["material_sha256"] = string(bytes.Repeat([]byte("0"), 64))
	os.WriteFile(filepath.Join(dir, "expectation"), encode(expected), 0600)
	if _, err = call(); err == nil {
		t.Fatal("Rust admitted unrelated EAR")
	}
	expected["material_sha256"] = negative.materialSHA256
	os.WriteFile(filepath.Join(dir, "expectation"), encode(expected), 0600)
	token[len(token)-10] ^= 1
	os.WriteFile(filepath.Join(dir, "token"), token, 0600)
	if _, err = call(); err == nil {
		t.Fatal("Rust admitted invalid signature")
	}
}

// Use one Go engine through direct C and authenticated remote interfaces. Every
// caller admits the original EAR; none has an evidence verification fallback.
func TestSnapshotNativeAndRemoteConsumers(t *testing.T) {
	cli, library := os.Getenv("CONFIDO_SNAPSHOT_CLI"), os.Getenv("CONFIDO_SNAPSHOT_LIBRARY")
	if cli == "" || library == "" {
		t.Skip("run scripts/check_snapshot.py")
	}
	cfg, ev, nonce := makeSnapshot(t, true, nil)
	runSDKConsumers(t, cfg, ev, nonce, nil, false)
	cfg, ev, nonce = signFixture(t, true, nil, tpm2.AlgSHA256, &strictFixture{})
	runSDKConsumers(t, cfg, ev, nonce, nil, false)
	platform := platformRequirements()
	platform.UpdatePolicy = "allow-provisional"
	platform.RequiredCurrentMitigations = []uint32{63}
	platform.RequiredLaunchMitigations = []uint32{6}
	cfg, ev, nonce = platformFixture(t, platform, strictFixture{changeReport: func(raw []byte) {
		v5Mitigations(raw)
		raw[56]++
	}})
	runSDKConsumers(t, cfg, ev, nonce, nil, false)
}

// Exercise ordinary collection, request, expectation and EAR APIs. For a fresh
// stage the mTLS test frontend forwards collection to the isolated JAN listener.
func runSDKConsumers(t *testing.T, cfg []byte, ev azurehcl.SnapshotEvidence, nonce, originalWire []byte, live bool) map[string]any {
	t.Helper()
	cli, library := os.Getenv("CONFIDO_SNAPSHOT_CLI"), os.Getenv("CONFIDO_SNAPSHOT_LIBRARY")
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("key")
	}
	key, _ := jwk.Import(private)
	keyJSON, _ := json.Marshal(key)
	signer := &earsigner.JWT{}
	if signer.Init(earsigner.Cfg{Alg: "EdDSA"}, keyJSON) != nil {
		t.Fatal("signer")
	}
	engine, err := New(signer, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	r := Request{4, engine.context, nonce, encode(ev), engine.materialSHA256, engine.modelSHA256}
	raw := encode(r)
	expected := map[string]any{"context": engine.context, "profile": ev.Profile, "nonce": base64.URLEncoding.EncodeToString(nonce), "request_sha256": contracts.Digest(raw), "evidence_sha256": contracts.Digest(r.Evidence), "material_sha256": engine.materialSHA256, "model_sha256": engine.modelSHA256, "not_before": time.Now().Unix() - 60, "not_after": time.Now().Unix() + 60}
	if live {
		start, err := strconv.ParseInt(os.Getenv("CONFIDO_GENOA_STARTED"), 10, 64)
		if err != nil {
			t.Fatal("attempt start")
		}
		expected["not_before"] = start
		expected["not_after"] = start + 120
	}
	dir := t.TempDir()
	files := map[string][]byte{"nonce": nonce, "table": ev.Certificates, "configuration": encode(map[string]json.RawMessage{"key": keyJSON, "admission": cfg}), "request": raw, "key": private.Public().(ed25519.PublicKey), "expectation": encode(expected)}
	toInts := func(raw []byte) []int {
		values := make([]int, len(raw))
		for i, v := range raw {
			values[i] = int(v)
		}
		return values
	}
	pcrs := make([][]int, len(ev.PCRs))
	for i, pcr := range ev.PCRs {
		pcrs[i] = toInts(pcr)
	}
	wire := encode(map[string]any{"profile": "azure-snp-vtpm-ima/1", "wireVersion": 1, "certificate": toInts(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ev.Certificate})), "evidence": map[string]any{"report": toInts(ev.HCL), "quote": map[string]any{"message": toInts(ev.Message), "signature": toInts(ev.Signature), "pcr_banks": []any{map[string]any{"algo": "Sha256", "pcr_values": pcrs}}}, "ima_measurements": ev.IMA}})
	if originalWire != nil {
		wire = originalWire
	}
	// Issue affirming EARs under the same verifier key for each weaker
	// contract. Exercise actual wrapper admission with the stronger expectation.
	if originalWire == nil {
		for _, measured := range []bool{false, true} {
			if measured && engine.context != StrictContext && engine.context != PlatformContext {
				continue
			}
			cfg, e, n := makeSnapshot(t, measured, nil)
			weak, err := New(signer, cfg)
			if err != nil {
				t.Fatal("weaker engine")
			}
			w := Request{4, weak.context, n, encode(e), weak.materialSHA256, weak.modelSHA256}
			token, err := weak.Verify(t.Context(), encode(w))
			weak.Close()
			if err != nil {
				t.Fatal("weaker native invocation")
			}
			files[fmt.Sprintf("weaker-%t", measured)] = token
		}
		if engine.context == PlatformContext {
			legacyCfg, legacyEvidence, legacyNonce := signFixture(t, true, nil, tpm2.AlgSHA256, &strictFixture{})
			legacy, err := New(signer, legacyCfg)
			if err != nil {
				t.Fatal("legacy strict engine")
			}
			legacyRequest := Request{4, StrictContext, legacyNonce, encode(legacyEvidence), legacy.materialSHA256, legacy.modelSHA256}
			token, err := legacy.Verify(t.Context(), encode(legacyRequest))
			legacy.Close()
			if err != nil {
				t.Fatal("legacy strict invocation")
			}
			files["weaker-strict"] = token
		}
	}
	files["wire"] = wire
	handler, err := httpapi.NewHTTPHandler(engine, 4, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var redirects atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/redirect-target")
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/redirect-target", func(w http.ResponseWriter, r *http.Request) { redirects.Add(1); w.WriteHeader(http.StatusBadRequest) })
	mux.Handle("/v4/", handler)
	if live {
		target, _ := url.Parse("http://127.0.0.1:18001")
		mux.Handle("/tee-report", httputil.NewSingleHostReverseProxy(target))
	} else {
		mux.HandleFunc("/tee-report", func(w http.ResponseWriter, r *http.Request) {
			var challenge struct {
				Nonce []byte `json:"nonce"`
			}
			if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&challenge) != nil || !bytes.Equal(challenge.Nonce, nonce) {
				w.WriteHeader(400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write(wire)
		})
	}
	server, client := snapshotTLSHost(t, mux)
	ca := server.TLS.Certificates[0].Certificate[1]
	clientCert := client.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
	clientKey, err := x509.MarshalPKCS8PrivateKey(clientCert.PrivateKey)
	if err != nil {
		t.Fatal("identity")
	}
	files["ca"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca})
	files["identity"] = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Certificate[0]}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKey})...)
	token, err := engine.Verify(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	files["token"] = token
	// Break only the quote signature. The native engine signs the negative
	// result for the new request; every adapter must preserve that outcome.
	invalid := ev
	invalid.Signature = bytes.Clone(ev.Signature)
	invalid.Signature[0] ^= 1
	negative := r
	negative.Evidence = encode(invalid)
	files["negative-request"] = encode(negative)

	for name, data := range files {
		if os.WriteFile(filepath.Join(dir, name), data, 0600) != nil {
			t.Fatal("fixture install")
		}
	}
	for _, args := range [][]string{
		{"collect", engine.context, server.URL + "/redirect", "nonce", "table", engine.materialSHA256, engine.modelSHA256, "ca", "identity"},
		{"appraise-remote", server.URL + "/redirect", "request", "key", "expectation", "ca", "identity"},
	} {
		cmd := exec.CommandContext(t.Context(), cli, args...)
		cmd.Dir = dir
		if cmd.Run() == nil {
			t.Fatal("Rust accepted a redirect")
		}
	}
	if redirects.Load() != 0 {
		t.Fatal("Rust resent input to a redirect target")
	}
	collect := exec.CommandContext(t.Context(), cli, "collect", engine.context, server.URL+"/tee-report", "nonce", "table", engine.materialSHA256, engine.modelSHA256, "ca", "identity")
	collect.Dir = dir
	collected, err := collect.Output()
	if err != nil {
		t.Fatal("Rust producer collection failed")
	}
	if os.WriteFile(filepath.Join(dir, "collected"), collected, 0600) != nil {
		t.Fatal("collected request")
	}
	prepare := exec.CommandContext(t.Context(), cli, "prepare", engine.context, "collected", "nonce", engine.materialSHA256, engine.modelSHA256, fmt.Sprint(expected["not_before"]), fmt.Sprint(expected["not_after"]))
	prepare.Dir = dir
	prepared, err := prepare.Output()
	if err != nil {
		t.Fatal("Rust independent expectation failed")
	}
	os.WriteFile(filepath.Join(dir, "prepared"), prepared, 0600)
	for _, args := range [][]string{{"appraise-native", library, "configuration", "collected", "key", "prepared"}, {"appraise-remote", server.URL + "/v4/appraise", "collected", "key", "prepared", "ca", "identity"}} {
		cmd := exec.CommandContext(t.Context(), cli, args...)
		cmd.Dir = dir
		output, err := cmd.Output()
		if err != nil {
			if failure, ok := err.(*exec.ExitError); ok {
				t.Fatalf("Rust backend consumer failed %s: %.512s", args[0], failure.Stderr)
			}
			t.Fatal("Rust backend consumer failed", args[0])
		}
		var admitted struct {
			Claims map[string]any `json:"claims"`
		}
		if json.Unmarshal(output, &admitted) != nil || admitted.Claims == nil {
			t.Fatal("admitted representation")
		}
		if consumerOutcome(t, output) != "affirming" {
			t.Fatal("Rust backend path changed the native outcome")
		}
	}
	if python := os.Getenv("CONFIDO_SNAPSHOT_PYTHON"); python != "" {
		cmd := exec.CommandContext(t.Context(), python, os.Getenv("CONFIDO_SNAPSHOT_PYTHON_TEST"), library, server.URL+"/v4/appraise")
		cmd.Dir = dir
		if cmd.Run() != nil {
			t.Fatal("Python native/remote consumer failed")
		}
	}
	if sdk := os.Getenv("CONFIDO_SNAPSHOT_BROWSER_SDK"); sdk != "" {
		cmd := exec.CommandContext(t.Context(), "node", os.Getenv("CONFIDO_SNAPSHOT_BROWSER_TEST"), sdk, server.URL+"/v4/appraise")
		cmd.Dir = dir
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("compiled WASM browser SDK admission failed: %.512s", output)
		}
	}

	outcomes := map[string]any{"rust": map[string]string{"request_sha256": contracts.Digest(collected), "native": "affirming", "mtls": "affirming"}}
	for name, env := range map[string]string{"python": "CONFIDO_SNAPSHOT_PYTHON", "wasm": "CONFIDO_SNAPSHOT_BROWSER_SDK"} {
		if os.Getenv(env) == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name+"-result"))
		var summary map[string]string
		if err != nil || json.Unmarshal(raw, &summary) != nil || summary["context"] != engine.context || len(summary["request_sha256"]) != 64 {
			t.Fatal("SDK outcome metadata")
		}
		outcomes[name] = summary
	}
	return outcomes
}

// Read only the native outcome for assertions; this is not a result translator.
func consumerOutcome(t *testing.T, raw []byte) string {
	t.Helper()
	var result struct {
		Claims struct {
			Submods map[string]struct {
				Status string `json:"ear.status"`
			} `json:"submods"`
		} `json:"claims"`
	}
	if json.Unmarshal(raw, &result) != nil {
		t.Fatal("invalid admitted EAR mapping")
	}
	return result.Claims.Submods["SEVSNP"].Status
}

// Real CA + end-entity certificates exercise strict Rustls/Python TLS clients.
func snapshotTLSHost(t *testing.T, h http.Handler) (*httptest.Server, *http.Client) {
	t.Helper()
	now := time.Now()
	caPub, caKey, _ := ed25519.GenerateKey(rand.Reader)
	authority := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "snapshot-test-ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, authority, authority, caPub, caKey)
	if err != nil {
		t.Fatal("test CA")
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal("test CA parse")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(serial int64, usage x509.ExtKeyUsage) tls.Certificate {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "snapshot-test-leaf"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"}}
		der, err := x509.CreateCertificate(rand.Reader, template, ca, pub, caKey)
		if err != nil {
			t.Fatal("test leaf")
		}
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}
	}
	server := httptest.NewUnstartedServer(h)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, Certificates: []tls.Certificate{issue(2, x509.ExtKeyUsageServerAuth)}}
	server.StartTLS()
	t.Cleanup(server.Close)
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{issue(3, x509.ExtKeyUsageClientAuth)}}}
	t.Cleanup(transport.CloseIdleConnections)
	return server, &http.Client{Transport: transport, Timeout: 10 * time.Second}
}
