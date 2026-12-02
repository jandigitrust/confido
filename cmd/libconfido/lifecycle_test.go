package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/verifier"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/services/vts/earsigner"
)

func failureKind(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != contracts.Fail(want).Error() {
		t.Fatalf("wanted %s", want)
	}
}
func newInstance() *instance { return &instance{attempts: map[uint64]context.CancelFunc{}} }

func TestAttemptIdentityLifetimeAndBound(t *testing.T) {
	e := newInstance()
	for _, id := range []uint64{3, 1, 2, 6, 5, 4, ^uint64(0), ^uint64(0) - 1} {
		if err := e.rememberAttempt(id); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []uint64{1, 3, 6, ^uint64(0)} {
		failureKind(t, e.rememberAttempt(id), "invalid_input")
	}
	if len(e.used) != 2 {
		t.Fatal("sequential IDs did not compress")
	}
	e = newInstance()
	for id := uint64(2); id <= maxAttemptRanges*2; id += 2 {
		if err := e.rememberAttempt(id); err != nil {
			t.Fatal(err)
		}
	}
	failureKind(t, e.rememberAttempt(maxAttemptRanges*2+2), "resource_limit")
	if err := e.rememberAttempt(3); err != nil {
		t.Fatal("adjacent ID should compact at capacity")
	}
	if err := e.rememberAttempt(maxAttemptRanges*2 + 2); err != nil {
		t.Fatal("compaction did not release range capacity")
	}
}

func TestAttemptCancellationAndPublication(t *testing.T) {
	e := newInstance()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := e.startAttempt(1, cancel); err != nil {
		t.Fatal(err)
	}
	if err := e.cancelAttempt(1); err != nil {
		t.Fatal(err)
	}
	published := false
	failureKind(t, e.completeAttempt(ctx, 1, func() { published = true }), "cancelled")
	if published {
		t.Fatal("cancelled result published")
	}
	failureKind(t, e.startAttempt(1, func() {}), "invalid_input")
	failureKind(t, e.cancelAttempt(1), "invalid_input")

	ctx2, cancel2 := context.WithCancel(t.Context())
	defer cancel2()
	if err := e.startAttempt(2, cancel2); err != nil {
		t.Fatal(err)
	}
	entering, release := make(chan struct{}), make(chan struct{})
	completed := make(chan error, 1)
	go func() { completed <- e.completeAttempt(ctx2, 2, func() { close(entering); <-release }) }()
	<-entering
	cancelled := make(chan error, 1)
	go func() { cancelled <- e.cancelAttempt(2) }()
	close(release)
	if err := <-completed; err != nil {
		t.Fatal(err)
	}
	failureKind(t, <-cancelled, "invalid_input")
}
func TestDeadlineDuringPublication(t *testing.T) {
	e := newInstance()
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(20*time.Millisecond))
	defer cancel()
	if err := e.startAttempt(1, cancel); err != nil {
		t.Fatal(err)
	}
	failureKind(t, e.completeAttempt(ctx, 1, func() { <-ctx.Done() }), "deadline")
	failureKind(t, e.cancelAttempt(1), "invalid_input")
}

func TestConcurrentCloseDrainsBeforeEveryReturn(t *testing.T) {
	verifier.InitializeRuntime()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.Import(private)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	signer := &earsigner.JWT{}
	if signer.Init(earsigner.Cfg{Alg: "EdDSA"}, raw) != nil {
		t.Fatal("signer")
	}
	cfg, err := os.ReadFile("../../contracts/examples/admission.json")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := verifier.New(signer, cfg)
	if err != nil {
		t.Fatal(err)
	}
	entry := newInstance()
	entry.engine = engine
	const handle = uint64(90001)
	instances.Store(handle, entry)
	entry.mu.RLock()
	done := make(chan struct{}, 2)
	var started sync.WaitGroup
	started.Add(2)
	for range 2 {
		go func() { started.Done(); closeInstance(handle); done <- struct{}{} }()
	}
	started.Wait()
	select {
	case <-done:
		t.Fatal("close returned before drain")
	case <-time.After(20 * time.Millisecond):
	}
	entry.mu.RUnlock()
	for range 2 {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("close failed to drain")
		}
	}
	if _, ok := instances.Load(handle); ok {
		t.Fatal("drained handle retained")
	}
	closeInstance(handle)
}
