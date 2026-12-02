package main

import (
	"encoding/json"
	"os"
	"runtime"
	"sync"
	"testing"

	"github.com/jandigitrust/confido/binding"
)

func bindingConfig(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../binding/testdata/legacy-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Configuration json.RawMessage `json:"configuration"`
	}
	if json.Unmarshal(raw, &f) != nil {
		t.Fatal("vector")
	}
	return f.Configuration
}
func TestBindingHandleDrainCapacityAndIsolation(t *testing.T) {
	first, err := newBinding(bindingConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	second, err := newBinding(bindingConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer closeBinding(second)
	value, _ := bindings.Load(first)
	entry := value.(*bindingInstance)
	for range cap(entry.active) {
		entry.active <- struct{}{}
	}
	called := false
	_, err = withBinding(first, func(*binding.Verifier) ([]byte, error) { called = true; return nil, nil })
	if err != binding.Capacity || called {
		t.Fatal("capacity did not reject before work")
	}
	for range cap(entry.active) {
		<-entry.active
	}
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		_, err := withBinding(first, func(*binding.Verifier) ([]byte, error) { close(entered); <-release; return []byte("done"), nil })
		if err != nil {
			t.Error(err)
		}
	}()
	<-entered
	var closers sync.WaitGroup
	returned := make(chan struct{}, 3)
	var unblockOnce sync.Once
	unblock := func() { unblockOnce.Do(func() { close(release) }) }
	defer func() { unblock(); <-finished; closers.Wait() }()
	for range 3 {
		closers.Go(func() { closeBinding(first); returned <- struct{}{} })
	}
	// With an admitted read lock held, TryRLock failing establishes that a
	// closer is waiting for its write lock. Keep the callback blocked until
	// that point; an early-returning close must fail rather than pass by timing.
	for {
		select {
		case <-returned:
			t.Fatal("close returned before admitted work drained")
		default:
		}
		if !entry.mu.TryRLock() {
			break
		}
		entry.mu.RUnlock()
		runtime.Gosched()
	}
	select {
	case <-returned:
		t.Fatal("close returned while callback remained blocked")
	default:
	}
	if _, ok := bindings.Load(first); !ok {
		t.Fatal("handle removed before drain")
	}
	unblock()
	<-finished
	closers.Wait()
	_, err = withBinding(first, func(*binding.Verifier) ([]byte, error) { t.Fatal("closed callback"); return nil, nil })
	if err != binding.Closed {
		t.Fatal("closed handle reused")
	}
	if _, err = withBinding(second, func(v *binding.Verifier) ([]byte, error) {
		p, e := v.Prepare("origin", make([]byte, 32))
		return p.State, e
	}); err != nil {
		t.Fatal("unrelated instance closed")
	}
	closeBinding(first)
}
func TestBindingEnvelopeRejections(t *testing.T) {
	v, err := binding.NewJSON(bindingConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`null`, `{}`, `{"origin":"x","challenge":[1]}`, `{"origin":"x","origin":"y","challenge":[]}`, `{"origin":"x","challenge":[null]}`, `{"origin":"\ud800","challenge":[]}`} {
		if _, err := prepareBinding(v, []byte(raw)); err != binding.InvalidContext {
			t.Fatal("malformed prepare accepted")
		}
	}
	for _, raw := range []string{`null`, `{}`, `{"state":[],"tls":null,"response":[]}`, `{"state":[],"tls":{},"response":null}`, `{"state":[],"tls":{},"response":[]}`} {
		if _, err := completeBinding(v, []byte(raw)); err == nil {
			t.Fatal("malformed completion accepted")
		}
	}
}

func TestOriginUnicodePreservesExactIdentifier(t *testing.T) {
	for _, raw := range []string{`"\ud800"`, `"\udfff"`, `"\ud800\u0061"`} {
		var origin originJSON
		if json.Unmarshal([]byte(raw), &origin) == nil {
			t.Fatal("unpaired surrogate accepted")
		}
	}
	for _, raw := range []string{`"\ud83d\ude00"`, `"\\ud800"`, `"é\u2028"`} {
		var origin originJSON
		if json.Unmarshal([]byte(raw), &origin) != nil {
			t.Fatal("valid origin rejected")
		}
	}
}

// Model the complete native call scope, including its output publication phase.
func withBinding(handle uint64, call func(*binding.Verifier) ([]byte, error)) ([]byte, error) {
	verifier, release, err := acquireBinding(handle)
	if err != nil {
		return nil, err
	}
	defer release()
	return call(verifier)
}
