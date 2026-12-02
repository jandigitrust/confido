package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jandigitrust/confido/contracts"
	"io"
	"mime"
	"net"
	"net/http"
	"time"
)

// HTTPHandler serves native v3 EAR appraisal to authenticated API clients.
type HTTPHandler struct {
	engine  Engine
	slots   chan struct{}
	timeout time.Duration
}

// NewHTTPHandler sets operation budgets. Embedders must also bound headers and
// socket I/O in their http.Server and require verified client certificates.
func NewHTTPHandler(engine Engine, concurrency int, timeout time.Duration) (*HTTPHandler, error) {
	if engine == nil || concurrency < 1 || timeout <= 0 {
		return nil, contracts.Fail("internal")
	}
	return &HTTPHandler{engine, make(chan struct{}, concurrency), timeout}, nil
}
func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		writeFailure(w, 401, contracts.Fail("internal"))
		return
	}
	if r.URL.Path == fmt.Sprintf("/v%d/selection", h.engine.RequestVersion()) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeFailure(w, http.StatusMethodNotAllowed, contracts.Fail("invalid_input"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(h.engine.Selection())
		return
	}
	if r.URL.Path == "/v2/verify" || r.URL.Path == "/v1/configuration/validate" {
		writeFailure(w, 410, contracts.Fail("unsupported_version"))
		return
	}
	if r.URL.Path != fmt.Sprintf("/v%d/appraise", h.engine.RequestVersion()) {
		writeFailure(w, 404, contracts.Fail("invalid_input"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeFailure(w, 405, contracts.Fail("invalid_input"))
		return
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writeFailure(w, 415, contracts.Fail("invalid_input"))
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		writeFailure(w, 503, contracts.Fail("capacity"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, contracts.MaxBundle))
	if err != nil {
		var limit *http.MaxBytesError
		var network net.Error
		if ctx.Err() != nil || (errors.As(err, &network) && network.Timeout()) {
			writeFailure(w, http.StatusGatewayTimeout, contracts.Fail("deadline"))
		} else if errors.As(err, &limit) {
			writeFailure(w, 413, contracts.Fail("resource_limit"))
		} else {
			writeFailure(w, 400, contracts.Fail("invalid_input"))
		}
		return
	}
	result, err := h.engine.Verify(ctx, raw)
	if err != nil {
		status := 500
		var f *contracts.Failure
		if errors.As(err, &f) {
			switch f.Kind {
			case "unsupported_version", "unsupported_profile":
				status = 422
			case "invalid_input", "invalid_policy", "invalid_context":
				status = 400
			case "capacity":
				status = 503
			case "closed":
				status = 410
			case "deadline":
				status = 504
			case "cancelled":
				status = 408
			case "resource_limit":
				status = 413
			}
		}
		if ctx.Err() != nil {
			status = 504
		}
		writeFailure(w, status, err)
		return
	}
	if ctx.Err() != nil {
		writeFailure(w, http.StatusGatewayTimeout, internal())
		return
	}
	w.Header().Set("Content-Type", "application/ear+jwt")
	w.WriteHeader(200)
	_, _ = w.Write(result)
}
func writeFailure(w http.ResponseWriter, status int, err error) {
	f := &contracts.Failure{Kind: "internal"}
	var typed *contracts.Failure
	if errors.As(err, &typed) {
		f = typed
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(f)
}

type Engine interface {
	Verify(context.Context, []byte) ([]byte, error)
	Selection() map[string]any
	RequestVersion() int
}
