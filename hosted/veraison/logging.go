package veraison

import (
	"github.com/spf13/viper"
	vlog "github.com/veraison/services/log"
)

// QuietUpstreamLogging is an explicit application initialization choice. Call
// before creating engines, never concurrently with appraisal. The pinned
// upstream fallback logger otherwise enables debug dumps, including policy data.
func QuietUpstreamLogging() error {
	v := viper.New()
	v.Set("level", "error")
	v.Set("output-paths", []string{"/dev/null"})
	v.Set("err-output-paths", []string{"/dev/null"})
	return vlog.Init(v, nil)
}
