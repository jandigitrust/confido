// Package veraison embeds VTS and the Rust stages in a single native process.
package veraison

/*
#cgo linux LDFLAGS: ${SRCDIR}/../native/target/release/libconfido_native.a -ldl -lpthread -lm
#include <stdint.h>
#include <stddef.h>
#include "native_identity.h"
static const char *confido_archive_identity(void) { return CONFIDO_NATIVE_ARCHIVE_SHA; }
uint32_t confido_stage_call(uint64_t, uint32_t, const uint8_t*, size_t, uint8_t**, size_t*);
void confido_stage_free(uint8_t*, size_t);
*/
import "C"
import (
	"context"
	"unsafe"
)

const (
	MaxBundle      = 16 * 1024 * 1024
	maxPayload     = MaxBundle
	maxBridgeReply = 24 * 1024 * 1024
)

type Failure struct {
	Kind string `json:"kind"`
}

func (f *Failure) Error() string { return "Confido invocation failure: " + f.Kind }
func internal() error            { return &Failure{Kind: "internal"} }

var nativeKinds = []string{"", "invalid_input", "invalid_policy", "invalid_context", "unsupported_profile", "unsupported_version", "resource_limit", "internal"}

// Retain the archive fingerprint in the compiled cgo object as well as its
// action inputs, so Go cannot reuse a binary linked against an older archive.
var nativeArchiveIdentity = C.GoString(C.confido_archive_identity())

// NativeArchiveSHA256 identifies the Rust archive supplied to this Go build.
func NativeArchiveSHA256() string { return nativeArchiveIdentity }

func knownKind(kind string) bool {
	for _, k := range nativeKinds[1:] {
		if k == kind {
			return true
		}
	}
	return false
}

// stageCall copies bounded output into Go and releases the Rust allocation.
// Rust retains no Go pointers. Cancellation is observed at every stage boundary;
// an in-progress primitive is bounded by input limits and cannot be preempted.
func stageCall(ctx context.Context, handle uint64, op uint32, input []byte) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, internal()
	}
	if len(input) > MaxBundle {
		return nil, &Failure{Kind: "resource_limit"}
	}
	var ptr *C.uint8_t
	if len(input) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&input[0]))
	}
	var output *C.uint8_t
	var length C.size_t
	code := uint32(C.confido_stage_call(C.uint64_t(handle), C.uint32_t(op), ptr, C.size_t(len(input)), &output, &length))
	if output != nil {
		defer C.confido_stage_free(output, length)
	}
	if code != 0 {
		if code >= uint32(len(nativeKinds)) {
			return nil, internal()
		}
		return nil, &Failure{Kind: nativeKinds[code]}
	}
	if length > MaxBundle || (ctx.Err() != nil && op != 1) {
		return nil, internal()
	}
	return C.GoBytes(unsafe.Pointer(output), C.int(length)), nil
}
