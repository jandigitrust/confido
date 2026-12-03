// Package policy renders only the fixed operator models in the contract catalog.
package policy

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"text/template"
)

//go:embed modules/*.rego
var modules embed.FS
var fixed = template.Must(template.New("").Funcs(template.FuncMap{
	"json": func(value any) (string, error) {
		raw, err := json.Marshal(value)
		return string(raw), err
	},
}).ParseFS(modules, "modules/*.rego"))

var errPlatform = errors.New("invalid platform policy")

type Parameters struct {
	MinimumGuestSVN uint32
	Platform        *Platform
}

func Render(module string, parameters Parameters) (string, error) {
	if (module == "platform" && !parameters.Platform.Valid()) || (module != "platform" && parameters.Platform != nil) {
		return "", errPlatform
	}
	var rules bytes.Buffer
	err := fixed.ExecuteTemplate(&rules, module+".rego", parameters)
	return rules.String(), err
}
