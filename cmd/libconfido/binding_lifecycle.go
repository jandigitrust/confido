package main

import (
	"encoding/json"
	"strconv"
	"sync"

	"github.com/jandigitrust/confido/binding"
	"github.com/jandigitrust/confido/contracts"
)

// Immutable binding instances are independent of appraiser initialization and
// admission. Close prevents new work and waits for operations already admitted.
type bindingInstance struct {
	mu       sync.RWMutex
	verifier *binding.Verifier
	active   chan struct{}
	closed   bool
}

var bindings sync.Map

func newBinding(raw []byte) (uint64, error) {
	verifier, err := binding.NewJSON(raw)
	if err != nil {
		return 0, err
	}
	id := next.Add(1) // Share the numeric namespace with appraisal handles.
	if id == 0 {
		return 0, binding.Internal
	}
	bindings.Store(id, &bindingInstance{verifier: verifier, active: make(chan struct{}, 16)})
	return id, nil
}

// acquireBinding keeps both computation and C output publication inside the
// admitted operation. The caller releases only after its output is finalized.
func acquireBinding(handle uint64) (*binding.Verifier, func(), error) {
	value, ok := bindings.Load(handle)
	if !ok {
		return nil, nil, binding.Closed
	}
	entry := value.(*bindingInstance)
	if !entry.mu.TryRLock() {
		return nil, nil, binding.Closed
	}
	if entry.closed {
		entry.mu.RUnlock()
		return nil, nil, binding.Closed
	}
	select {
	case entry.active <- struct{}{}:
	default:
		entry.mu.RUnlock()
		return nil, nil, binding.Capacity
	}
	release := func() { <-entry.active; entry.mu.RUnlock() }
	return entry.verifier, release, nil
}
func closeBinding(handle uint64) {
	value, ok := bindings.Load(handle)
	if !ok {
		return
	}
	entry := value.(*bindingInstance)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	entry.closed = true
	bindings.CompareAndDelete(handle, entry)
}
func prepareBinding(v *binding.Verifier, raw []byte) ([]byte, error) {
	var input struct {
		Origin    originJSON     `json:"origin"`
		Challenge binding.Octets `json:"challenge"`
	}
	if contracts.Decode(raw, &input) != nil {
		return nil, binding.InvalidContext
	}
	result, err := v.Prepare(string(input.Origin), input.Challenge)
	if err != nil {
		return nil, err
	}
	return json.Marshal(result)
}
func completeBinding(v *binding.Verifier, raw []byte) ([]byte, error) {
	var input struct {
		State *binding.Octets `json:"state"`
		TLS   *struct {
			Version     *uint16         `json:"negotiated_version"`
			Exporter    *binding.Octets `json:"exporter"`
			Certificate *binding.Octets `json:"peer_certificate_der"`
		} `json:"tls"`
		Response *binding.Octets `json:"response"`
	}
	if contracts.Decode(raw, &input) != nil || input.State == nil || input.TLS == nil || input.Response == nil {
		return nil, binding.InvalidContext
	}
	tls := input.TLS
	if tls.Version == nil || tls.Exporter == nil || tls.Certificate == nil {
		return nil, binding.InvalidContext
	}
	result, err := v.Complete(*input.State, binding.TLSContext{NegotiatedVersion: *tls.Version, Exporter: *tls.Exporter, PeerCertificateDER: *tls.Certificate}, *input.Response)
	if err != nil {
		return nil, err
	}
	return json.Marshal(result)
}

// encoding/json replaces unpaired UTF-16 surrogates with U+FFFD. Reject those
// escapes instead of silently changing the caller's exact origin identifier.
type originJSON string

func (o *originJSON) UnmarshalJSON(raw []byte) error {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return binding.InvalidContext
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return binding.InvalidContext
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return binding.InvalidContext
		}
		value, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return binding.InvalidContext
		}
		i += 4
		if value >= 0xdc00 && value <= 0xdfff {
			return binding.InvalidContext
		}
		if value < 0xd800 || value > 0xdbff {
			continue
		}
		if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
			return binding.InvalidContext
		}
		low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return binding.InvalidContext
		}
		i += 6
	}
	*o = originJSON(text)
	return nil
}
