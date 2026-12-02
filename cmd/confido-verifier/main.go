// confido-verifier serves native appraisal v3 with mandatory client TLS auth.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"github.com/jandigitrust/confido/internal/httpapi"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jandigitrust/confido/verifier"
	"github.com/veraison/services/vts/earsigner"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run validates operator configuration and drains engine work on termination.
func run() error {
	verifier.InitializeRuntime()
	listen := flag.String("listen", "127.0.0.1:8443", "HTTPS listen address")
	cert := flag.String("tls-cert", "", "server certificate file")
	key := flag.String("tls-key", "", "server private key file")
	clientCA := flag.String("client-ca", "", "CA file authorizing service clients")
	admission := flag.String("config", "", "operator-approved native admission configuration")
	earKey := flag.String("ear-key", "", "private JWK for EAR signing (EdDSA)")
	concurrency := flag.Int("max-concurrent", 4, "maximum in-flight operations")
	timeout := flag.Duration("timeout", 30*time.Second, "overall request deadline")
	flag.Parse()
	if *cert == "" || *key == "" || *clientCA == "" || *earKey == "" || *admission == "" || *timeout <= 0 {
		return fmt.Errorf("TLS certificate/key, client CA, EAR key, config and positive timeout are required")
	}
	caBytes, err := os.ReadFile(*clientCA)
	if err != nil {
		return fmt.Errorf("cannot read client CA")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return fmt.Errorf("invalid client CA")
	}
	signingKey, err := os.ReadFile(*earKey)
	if err != nil {
		return fmt.Errorf("cannot read EAR key")
	}
	signer := &earsigner.JWT{}
	if err := signer.Init(earsigner.Cfg{Alg: "EdDSA"}, signingKey); err != nil {
		return fmt.Errorf("invalid EAR signing key")
	}
	configBytes, err := os.ReadFile(*admission)
	if err != nil || len(configBytes) > verifier.MaxBundle {
		return fmt.Errorf("invalid native admission configuration")
	}
	engine, err := verifier.NewWithOptions(signer, configBytes, verifier.Options{Concurrency: *concurrency, Timeout: *timeout, Diagnostics: slog.Default()})
	if err != nil {
		return err
	}
	defer engine.Close()
	handler, err := httpapi.NewHTTPHandler(engine, *concurrency, *timeout)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	server := &http.Server{
		Addr: *listen, Handler: handler,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: *timeout, WriteTimeout: *timeout + time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	shutdown := make(chan struct{})
	go func() {
		defer close(shutdown)
		<-ctx.Done()
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(drain) != nil {
			_ = server.Close()
		}
	}()
	if err := server.ListenAndServeTLS(*cert, *key); err != nil {
		if err == http.ErrServerClosed {
			<-shutdown
			return nil
		}
		return fmt.Errorf("verifier service stopped")
	}
	return nil
}
