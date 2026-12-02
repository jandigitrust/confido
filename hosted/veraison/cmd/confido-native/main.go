// Build with -buildmode=c-shared. This library embeds the same native VTS engine
// as confido-hosted and owns every output buffer until confido_v2_buffer_free.
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"
import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"unsafe"

	hosted "github.com/jandigitrust/confido/hosted/veraison"
	"github.com/veraison/services/vts/earsigner"
)

type instance struct {
	mu     sync.RWMutex
	engine *hosted.Engine
	closed bool
}

var instances sync.Map
var next atomic.Uint64
var runtimeOnce sync.Once
var runtimeReady atomic.Bool

//export confido_v2_runtime_init
func confido_v2_runtime_init() C.uint32_t {
	runtimeOnce.Do(func() { runtimeReady.Store(hosted.QuietUpstreamLogging() == nil) })
	if runtimeReady.Load() {
		return 0
	}
	return 7
}

//export confido_abi_version
func confido_abi_version() C.uint32_t { return 2 }

func input(ptr *C.uchar, n C.size_t) ([]byte, bool) {
	if n > hosted.MaxBundle || (ptr == nil && n != 0) {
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

//export confido_v2_engine_new
func confido_v2_engine_new(key *C.uchar, n C.size_t) (result C.uint64_t) {
	defer func() {
		if recover() != nil {
			result = 0
		}
	}()
	if !runtimeReady.Load() {
		return 0
	}
	bytes, ok := input(key, n)
	if !ok {
		return 0
	}
	var configuration struct {
		Key       json.RawMessage `json:"key"`
		Admission json.RawMessage `json:"admission"`
	}
	if json.Unmarshal(bytes, &configuration) != nil {
		return 0
	}
	signer := &earsigner.JWT{}
	if signer.Init(earsigner.Cfg{Alg: "EdDSA"}, configuration.Key) != nil {
		return 0
	}
	engine, err := hosted.New(signer, configuration.Admission)
	if err != nil {
		return 0
	}
	id := next.Add(1)
	if id == 0 {
		engine.Close()
		return 0
	}
	instances.Store(id, &instance{engine: engine})
	return C.uint64_t(id)
}

//export confido_v2_engine_verify
func confido_v2_engine_verify(handle C.uint64_t, ptr *C.uchar, size C.size_t, out **C.uchar, n *C.size_t) (resultCode C.uint32_t) {
	defer func() {
		if recover() != nil {
			resultCode = 7
		}
	}()
	if out == nil || n == nil {
		return 7
	}
	*out = nil
	*n = 0
	if size > hosted.MaxBundle {
		return 6
	}
	bytes, ok := input(ptr, size)
	if !ok {
		return 7
	}
	value, ok := instances.Load(uint64(handle))
	if !ok {
		return 7
	}
	entry := value.(*instance)
	entry.mu.RLock()
	defer entry.mu.RUnlock()
	if entry.closed {
		return 7
	}
	result, err := entry.engine.Verify(context.Background(), bytes)
	if err != nil {
		kind := "internal"
		if e, ok := err.(*hosted.Failure); ok {
			kind = e.Kind
		}
		body, _ := json.Marshal(map[string]string{"kind": kind})
		reply(out, n, body)
		return 1
	}
	reply(out, n, result)
	return 0
}

//export confido_v2_engine_close
func confido_v2_engine_close(handle C.uint64_t) {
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

//export confido_v2_buffer_free
func confido_v2_buffer_free(ptr unsafe.Pointer) { C.free(ptr) }
func main()                                     {}

//export confido_v2_engine_selection
func confido_v2_engine_selection(handle C.uint64_t, out **C.uchar, n *C.size_t) C.uint32_t {
	if out == nil || n == nil {
		return 7
	}
	*out = nil
	*n = 0
	value, ok := instances.Load(uint64(handle))
	if !ok {
		return 7
	}
	entry := value.(*instance)
	entry.mu.RLock()
	defer entry.mu.RUnlock()
	if entry.closed {
		return 7
	}
	raw, err := json.Marshal(entry.engine.Selection())
	if err != nil {
		return 7
	}
	reply(out, n, raw)
	return 0
}
