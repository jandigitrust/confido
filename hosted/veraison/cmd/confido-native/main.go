// Build with -buildmode=c-shared. This library embeds the same VTS/Rust engine
// as confido-hosted and owns every output buffer until confido_buffer_free.
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"
import (
	"context"
	"encoding/json"
	hosted "github.com/jandigitrust/confido/hosted/veraison"
	"github.com/veraison/services/vts/earsigner"
	"sync"
	"sync/atomic"
	"unsafe"
)

type instance struct {
	mu     sync.RWMutex
	engine *hosted.Engine
	closed bool
}

var instances sync.Map
var next atomic.Uint64

//export confido_abi_version
func confido_abi_version() C.uint32_t { return 1 }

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

//export confido_engine_new
func confido_engine_new(key *C.uchar, n C.size_t) (result C.uint64_t) {
	defer func() {
		if recover() != nil {
			result = 0
		}
	}()
	bytes, ok := input(key, n)
	if !ok {
		return 0
	}
	signer := &earsigner.JWT{}
	if signer.Init(earsigner.Cfg{Alg: "EdDSA"}, bytes) != nil {
		return 0
	}
	engine, err := hosted.New(signer)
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

//export confido_engine_verify
func confido_engine_verify(handle C.uint64_t, ptr *C.uchar, size C.size_t, out **C.uchar, n *C.size_t) (resultCode C.uint32_t) {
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

//export confido_engine_close
func confido_engine_close(handle C.uint64_t) {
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

//export confido_buffer_free
func confido_buffer_free(ptr unsafe.Pointer) { C.free(ptr) }
func main()                                  {}
