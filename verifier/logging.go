package verifier

import (
	"sync"
	"sync/atomic"

	vlog "github.com/veraison/services/log"
)

var loggingOnce sync.Once
var loggingReady atomic.Bool

// InitializeRuntime disables upstream payload logging before any engines are
// created. It leaves application loggers, standard streams and files alone.
// Applications can supply their own redacted operation logger in Options.
func InitializeRuntime() {
	loggingOnce.Do(func() { vlog.DisablePayloadLogging(); loggingReady.Store(true) })
}
