package main

import (
	"context"
	"sort"
	"time"

	"github.com/jandigitrust/confido/contracts"
	"github.com/jandigitrust/confido/verifier"
)

// Sequential IDs occupy one interval. Bound fragmentation without forgetting an
// accepted ID: a delayed cancellation can never address a later invocation.
const maxAttemptRanges = 4096

type attemptRange struct{ first, last uint64 }

// rememberAttempt runs with attemptMu held. Failed admission does not reserve IDs.
func (e *instance) rememberAttempt(id uint64) error {
	i := sort.Search(len(e.used), func(i int) bool { return e.used[i].last >= id })
	if i < len(e.used) && e.used[i].first <= id {
		return contracts.Fail("invalid_input")
	}
	left := i > 0 && e.used[i-1].last == id-1
	right := i < len(e.used) && id != ^uint64(0) && e.used[i].first == id+1
	switch {
	case left && right:
		e.used[i-1].last = e.used[i].last
		e.used = append(e.used[:i], e.used[i+1:]...)
	case left:
		e.used[i-1].last = id
	case right:
		e.used[i].first = id
	default:
		if len(e.used) >= maxAttemptRanges {
			return contracts.Fail("resource_limit")
		}
		e.used = append(e.used, attemptRange{})
		copy(e.used[i+1:], e.used[i:])
		e.used[i] = attemptRange{id, id}
	}
	return nil
}

func (e *instance) startAttempt(id uint64, cancel context.CancelFunc) error {
	e.attemptMu.Lock()
	defer e.attemptMu.Unlock()
	if len(e.attempts) >= verifier.DefaultConcurrency {
		return contracts.Fail("capacity")
	}
	if err := e.rememberAttempt(id); err != nil {
		return err
	}
	e.attempts[id] = cancel
	return nil
}
func (e *instance) retireAttempt(id uint64) {
	e.attemptMu.Lock()
	defer e.attemptMu.Unlock()
	delete(e.attempts, id)
}
func attemptError(ctx context.Context) error {
	if ctx.Err() == context.DeadlineExceeded {
		return contracts.Fail("deadline")
	}
	// The timer callback may not have run yet when the wall deadline expires.
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return contracts.Fail("deadline")
	}
	if ctx.Err() != nil {
		return contracts.Fail("cancelled")
	}
	return nil
}

// Completion and cancellation share a linearization point. A successful cancel
// prevents publication; after publication the ID is completed and cannot cancel.
func (e *instance) completeAttempt(ctx context.Context, id uint64, publish func()) error {
	e.attemptMu.Lock()
	defer e.attemptMu.Unlock()
	defer delete(e.attempts, id)
	if err := attemptError(ctx); err != nil {
		return err
	}
	publish()
	return attemptError(ctx)
}
func (e *instance) cancelAttempt(id uint64) error {
	e.attemptMu.Lock()
	defer e.attemptMu.Unlock()
	cancel, ok := e.attempts[id]
	if !ok {
		return contracts.Fail("invalid_input")
	}
	cancel()
	return nil
}

// Keep the registry entry until drain completes. Concurrent close callers that
// observed it all wait on the same lock before any of them can return.
func closeInstance(handle uint64) {
	value, ok := instances.Load(handle)
	if !ok {
		return
	}
	entry := value.(*instance)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if !entry.closed {
		entry.closed = true
		entry.engine.Close()
	}
	instances.CompareAndDelete(handle, entry)
}
