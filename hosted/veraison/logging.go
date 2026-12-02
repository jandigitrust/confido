package veraison

import (
	"github.com/spf13/viper"
	vlog "github.com/veraison/services/log"
	"sync"
	"sync/atomic"
)

var loggingOnce sync.Once
var loggingReady atomic.Bool
var loggingError error

// QuietUpstreamLogging is an explicit application initialization choice. Call
// before creating engines, never concurrently with appraisal. The pinned
// upstream fallback logger otherwise enables debug dumps, including policy data.
func QuietUpstreamLogging() error {
	loggingOnce.Do(func() {
		v := viper.New()
		v.Set("level", "error")
		v.Set("output-paths", []string{"/dev/null"})
		v.Set("err-output-paths", []string{"/dev/null"})
		loggingError = vlog.Init(v, nil)
		loggingReady.Store(loggingError == nil)
	})
	return loggingError
}
