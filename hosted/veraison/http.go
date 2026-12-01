package veraison

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"time"
)

// HTTPHandler exposes explicit hosted execution over mutually authenticated TLS.
// The caller controls the complete envelope. Client-CA admission authorizes that
// caller to submit policy; it does not approve a peer-provided policy for them.
type HTTPHandler struct {
	engine  *Engine
	slots   chan struct{}
	timeout time.Duration
}

// NewHTTPHandler sets service budgets; the executable additionally bounds socket
// and header I/O. Embedders must configure equivalent http.Server limits.
func NewHTTPHandler(engine *Engine, concurrency int, timeout time.Duration) (*HTTPHandler, error) {
	if engine == nil || concurrency < 1 || timeout <= 0 {
		return nil, internal()
	}
	return &HTTPHandler{engine: engine, slots: make(chan struct{}, concurrency), timeout: timeout}, nil
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		writeFailure(w, http.StatusUnauthorized, internal())
		return
	}
	if r.URL.Path != "/v2/verify" && r.URL.Path != "/v1/configuration/validate" {
		writeFailure(w, http.StatusNotFound, &Failure{Kind: "invalid_input"})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeFailure(w, http.StatusMethodNotAllowed, &Failure{Kind: "invalid_input"})
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		writeFailure(w, http.StatusUnsupportedMediaType, &Failure{Kind: "invalid_input"})
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		writeFailure(w, http.StatusServiceUnavailable, internal())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	// The executable's HTTP server also enforces ReadTimeout. Setting the
	// request deadline here includes body reads in the per-request budget.
	deadline, _ := ctx.Deadline()
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	input, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBundle))
	if err != nil {
		var limit *http.MaxBytesError
		var network net.Error
		if ctx.Err() != nil || (errors.As(err, &network) && network.Timeout()) {
			writeFailure(w, http.StatusGatewayTimeout, internal())
		} else if errors.As(err, &limit) {
			writeFailure(w, http.StatusRequestEntityTooLarge, &Failure{Kind: "resource_limit"})
		} else {
			writeFailure(w, http.StatusBadRequest, &Failure{Kind: "invalid_input"})
		}
		return
	}
	var result []byte
	if r.URL.Path == "/v1/configuration/validate" {
		err = h.engine.ValidateConfiguration(ctx, input)
	} else {
		result, err = h.engine.Verify(ctx, input)
	}
	if err != nil {
		status := http.StatusInternalServerError
		var failure *Failure
		if errors.As(err, &failure) {
			switch failure.Kind {
			case "resource_limit":
				status = http.StatusRequestEntityTooLarge
			case "unsupported_version", "unsupported_profile":
				status = http.StatusUnprocessableEntity
			case "invalid_input", "invalid_policy", "invalid_context":
				status = http.StatusBadRequest
			}
		}
		if ctx.Err() != nil {
			status = http.StatusGatewayTimeout
		}
		writeFailure(w, status, err)
		return
	}
	if r.URL.Path == "/v1/configuration/validate" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(result)
}

func writeFailure(w http.ResponseWriter, status int, err error) {
	failure := &Failure{Kind: "internal"}
	var classified *Failure
	if errors.As(err, &classified) && knownKind(classified.Kind) {
		failure = classified
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(failure)
}
