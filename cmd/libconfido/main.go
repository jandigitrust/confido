// Build with -buildmode=c-shared. This library embeds the same native VTS engine
// as confido-verifier and owns every output buffer until confido_v3_buffer_free.
package main

/*
#include <stdint.h>
#include <stdlib.h>

enum confido_v3_status {
    CONFIDO_OK = 0,
    CONFIDO_INVALID_INPUT = 1,
    CONFIDO_INVALID_CONTEXT = 2,
    CONFIDO_INVALID_POLICY = 3,
    CONFIDO_INVALID_CONFIGURATION = 4,
    CONFIDO_INVALID_MATERIAL = 5,
    CONFIDO_UNSUPPORTED_PROFILE = 6,
    CONFIDO_UNSUPPORTED_VERSION = 7,
    CONFIDO_UNSUPPORTED_PROVIDER = 8,
    CONFIDO_NOT_INITIALIZED = 9,
    CONFIDO_CLOSED = 10,
    CONFIDO_CAPACITY = 11,
    CONFIDO_DEADLINE = 12,
    CONFIDO_CANCELLED = 13,
    CONFIDO_RESOURCE_LIMIT = 14,
    CONFIDO_UNAUTHORIZED = 15,
    CONFIDO_TRANSPORT = 16,
    CONFIDO_INTERNAL = 17
};
*/
import "C"
import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jandigitrust/confido/contracts"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/jandigitrust/confido/verifier"
	"github.com/veraison/services/vts/earsigner"
)

type instance struct {
	mu        sync.RWMutex
	engine    *verifier.Engine
	attemptMu sync.Mutex
	attempts  map[uint64]context.CancelFunc
	closed    bool
}

var instances sync.Map
var next atomic.Uint64
var runtimeOnce sync.Once
var runtimeReady atomic.Bool

//export confido_v3_runtime_init
func confido_v3_runtime_init() C.uint32_t {
	runtimeOnce.Do(func() { verifier.InitializeRuntime(); runtimeReady.Store(true) })
	if runtimeReady.Load() {
		return 0
	}
	return code(contracts.Fail("internal"))
}

//export confido_abi_version
func confido_abi_version() C.uint32_t { return 3 }

func input(ptr *C.uchar, n C.size_t) ([]byte, bool) {
	if n > verifier.MaxBundle || (ptr == nil && n != 0) {
		return nil, false
	}
	return C.GoBytes(unsafe.Pointer(ptr), C.int(n)), true
}
func reply(out **C.uchar, n *C.size_t, bytes []byte) {
	if len(bytes) == 0 {
		return
	}
	*out = (*C.uchar)(C.CBytes(bytes))
	*n = C.size_t(len(bytes))
}

// Codes correspond to the immutable ABI 3 ordering in the contract catalog.
// Construction and cancellation return a category without allocating a buffer.
func code(err error) C.uint32_t {
	var failure *contracts.Failure
	if errors.As(err, &failure) {
		return C.uint32_t(contracts.ErrorCode(failure.Kind))
	}
	return C.uint32_t(contracts.ErrorCode("internal"))
}

//export confido_v3_engine_new
func confido_v3_engine_new(key *C.uchar, n C.size_t, handle *C.uint64_t) (rc C.uint32_t) {
	defer func() {
		if recover() != nil {
			rc = code(contracts.Fail("internal"))
		}
	}()
	if handle == nil {
		return code(contracts.Fail("invalid_input"))
	}
	*handle = 0
	if !runtimeReady.Load() {
		return code(contracts.Fail("not_initialized"))
	}
	if n > verifier.MaxBundle {
		return code(contracts.Fail("resource_limit"))
	}
	raw, ok := input(key, n)
	if !ok {
		return code(contracts.Fail("invalid_configuration"))
	}
	var cfg struct {
		Key       json.RawMessage `json:"key"`
		Admission json.RawMessage `json:"admission"`
	}
	if contracts.Decode(raw, &cfg) != nil {
		return code(contracts.Fail("invalid_configuration"))
	}
	signer := &earsigner.JWT{}
	if signer.Init(earsigner.Cfg{Alg: "EdDSA"}, cfg.Key) != nil {
		return code(contracts.Fail("invalid_configuration"))
	}
	engine, err := verifier.New(signer, cfg.Admission)
	if err != nil {
		return code(err)
	}
	id := next.Add(1)
	if id == 0 {
		engine.Close()
		return code(contracts.Fail("internal"))
	}
	instances.Store(id, &instance{engine: engine, attempts: make(map[uint64]context.CancelFunc)})
	*handle = C.uint64_t(id)
	return 0
}

//export confido_v3_engine_verify
func confido_v3_engine_verify(handle, attempt C.uint64_t, budgetMS C.uint32_t, ptr *C.uchar, size C.size_t, out **C.uchar, n *C.size_t) (rc C.uint32_t) {
	defer func() {
		if recover() != nil {
			rc = code(contracts.Fail("internal"))
		}
	}()
	if out == nil || n == nil {
		return code(contracts.Fail("invalid_input"))
	}
	*out = nil
	*n = 0
	if attempt == 0 || budgetMS == 0 || budgetMS > 120000 {
		return code(contracts.Fail("invalid_input"))
	}
	if size > verifier.MaxBundle {
		return code(contracts.Fail("resource_limit"))
	}
	value, ok := instances.Load(uint64(handle))
	if !ok {
		return code(contracts.Fail("closed"))
	}
	entry := value.(*instance)
	if !entry.mu.TryRLock() {
		return code(contracts.Fail("closed"))
	}
	defer entry.mu.RUnlock()
	if entry.closed {
		return code(contracts.Fail("closed"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(budgetMS)*time.Millisecond)
	defer cancel()
	entry.attemptMu.Lock()
	if _, duplicate := entry.attempts[uint64(attempt)]; duplicate {
		entry.attemptMu.Unlock()
		return code(contracts.Fail("invalid_input"))
	}
	if len(entry.attempts) >= verifier.DefaultConcurrency {
		entry.attemptMu.Unlock()
		return code(contracts.Fail("capacity"))
	}
	entry.attempts[uint64(attempt)] = cancel
	entry.attemptMu.Unlock()
	defer func() { entry.attemptMu.Lock(); delete(entry.attempts, uint64(attempt)); entry.attemptMu.Unlock() }()
	raw, ok := input(ptr, size)
	if !ok {
		return code(contracts.Fail("invalid_input"))
	}
	result, err := entry.engine.Verify(ctx, raw)
	if err != nil {
		return code(err)
	}
	reply(out, n, result)
	return 0
}

//export confido_v3_engine_cancel
func confido_v3_engine_cancel(handle, attempt C.uint64_t) C.uint32_t {
	value, ok := instances.Load(uint64(handle))
	if !ok {
		return code(contracts.Fail("closed"))
	}
	entry := value.(*instance)
	entry.attemptMu.Lock()
	defer entry.attemptMu.Unlock()
	cancel, ok := entry.attempts[uint64(attempt)]
	if !ok {
		return code(contracts.Fail("invalid_input"))
	}
	cancel()
	return 0
}

//export confido_v3_engine_close
func confido_v3_engine_close(handle C.uint64_t) {
	defer func() { _ = recover() }()
	value, ok := instances.LoadAndDelete(uint64(handle))
	if !ok {
		return
	}
	entry := value.(*instance)
	entry.mu.Lock()
	defer entry.mu.Unlock()
	entry.closed = true
	entry.engine.Close()
}

//export confido_v3_buffer_free
func confido_v3_buffer_free(ptr unsafe.Pointer) { C.free(ptr) }
func main()                                     {}

//export confido_v3_engine_selection
func confido_v3_engine_selection(handle C.uint64_t, out **C.uchar, n *C.size_t) C.uint32_t {
	if out == nil || n == nil {
		return code(contracts.Fail("invalid_input"))
	}
	*out = nil
	*n = 0
	value, ok := instances.Load(uint64(handle))
	if !ok {
		return code(contracts.Fail("closed"))
	}
	entry := value.(*instance)
	entry.mu.RLock()
	defer entry.mu.RUnlock()
	if entry.closed {
		return code(contracts.Fail("closed"))
	}
	raw, err := json.Marshal(entry.engine.Selection())
	if err != nil {
		return code(contracts.Fail("internal"))
	}
	reply(out, n, raw)
	return 0
}
