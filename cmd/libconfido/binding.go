package main

/*
#include <stdint.h>
#include <stdlib.h>

enum confido_binding_v1_status {
    CONFIDO_BINDING_OK = 0,
    CONFIDO_BINDING_INVALID_CONFIGURATION = 1,
    CONFIDO_BINDING_INVALID_PROFILE = 2,
    CONFIDO_BINDING_UNSUPPORTED_PROFILE = 3,
    CONFIDO_BINDING_UNSUPPORTED_TLS_VERSION = 4,
    CONFIDO_BINDING_INVALID_CONTEXT = 5,
    CONFIDO_BINDING_MISSING_EVIDENCE = 6,
    CONFIDO_BINDING_MALFORMED_EVIDENCE = 7,
    CONFIDO_BINDING_INVALID_SIGNATURE = 8,
    CONFIDO_BINDING_MISMATCH = 9,
    CONFIDO_BINDING_REJECTED = 10,
    CONFIDO_BINDING_RESOURCE_LIMIT = 11,
    CONFIDO_BINDING_CLOSED = 12,
    CONFIDO_BINDING_INTERNAL = 13,
    CONFIDO_BINDING_CAPACITY = 14
};
*/
import "C"
import (
	"errors"
	"github.com/jandigitrust/confido/binding"
	"github.com/jandigitrust/confido/contracts"
	"unsafe"
)

func bindingCode(err error) C.uint32_t {
	if err == nil {
		return 0
	}
	var failure binding.Error
	if errors.As(err, &failure) {
		return C.uint32_t(failure)
	}
	return C.uint32_t(binding.Internal)
}

// Binding functions use a separate ABI/version/error namespace. Existing
// appraisal ABI 3 symbols and their numerical outcomes remain unchanged.

//export confido_binding_abi_version
func confido_binding_abi_version() C.uint32_t { return 1 }

// bindingOutput clears slots before work and owns cleanup on every failure,
// including a recovered panic. Only successful calls publish an allocation.
func bindingOutput(out **C.uchar, n *C.size_t, call func() ([]byte, error)) (rc C.uint32_t) {
	if out == nil || n == nil {
		return bindingCode(binding.InvalidContext)
	}
	*out = nil
	*n = 0
	defer func() {
		if recover() != nil {
			C.free(unsafe.Pointer(*out))
			*out = nil
			*n = 0
			rc = bindingCode(binding.Internal)
		}
	}()
	raw, err := call()
	if err != nil {
		return bindingCode(err)
	}
	if len(raw) > binding.MaxEnvelope {
		return bindingCode(binding.ResourceLimit)
	}
	reply(out, n, raw)
	return 0
}

//export confido_binding_v1_capabilities
func confido_binding_v1_capabilities(out **C.uchar, n *C.size_t) C.uint32_t {
	return bindingOutput(out, n, func() ([]byte, error) { return contracts.BindingCapabilities(), nil })
}

//export confido_binding_v1_new
func confido_binding_v1_new(raw *C.uchar, n C.size_t, handle *C.uint64_t) (rc C.uint32_t) {
	defer func() {
		if recover() != nil {
			rc = bindingCode(binding.Internal)
		}
	}()
	if handle == nil {
		return bindingCode(binding.InvalidContext)
	}
	*handle = 0
	if n > binding.MaxConfiguration {
		return bindingCode(binding.ResourceLimit)
	}
	bytes, ok := input(raw, n)
	if !ok {
		return bindingCode(binding.InvalidConfiguration)
	}
	id, err := newBinding(bytes)
	if err != nil {
		return bindingCode(err)
	}
	*handle = C.uint64_t(id)
	return 0
}

func callBinding(handle C.uint64_t, raw *C.uchar, n C.size_t, out **C.uchar, size *C.size_t, prepare bool) C.uint32_t {
	var release func()
	// Release after bindingOutput has allocated/published the caller's buffer,
	// including on failure or panic. Close therefore waits for publication too.
	defer func() {
		if release != nil {
			release()
		}
	}()
	return bindingOutput(out, size, func() ([]byte, error) {
		if n > binding.MaxEnvelope {
			return nil, binding.ResourceLimit
		}
		verifier, done, err := acquireBinding(uint64(handle))
		if err != nil {
			return nil, err
		}
		release = done
		bytes, ok := input(raw, n)
		if !ok {
			return nil, binding.InvalidContext
		}
		if prepare {
			return prepareBinding(verifier, bytes)
		}
		return completeBinding(verifier, bytes)
	})
}

//export confido_binding_v1_prepare
func confido_binding_v1_prepare(handle C.uint64_t, raw *C.uchar, n C.size_t, out **C.uchar, size *C.size_t) C.uint32_t {
	return callBinding(handle, raw, n, out, size, true)
}

//export confido_binding_v1_complete
func confido_binding_v1_complete(handle C.uint64_t, raw *C.uchar, n C.size_t, out **C.uchar, size *C.size_t) C.uint32_t {
	return callBinding(handle, raw, n, out, size, false)
}

//export confido_binding_v1_close
func confido_binding_v1_close(handle C.uint64_t) {
	defer func() { _ = recover() }()
	closeBinding(uint64(handle))
}

//export confido_binding_v1_buffer_free
func confido_binding_v1_buffer_free(ptr unsafe.Pointer) { C.free(ptr) }
