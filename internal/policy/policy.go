// Package policy renders only the fixed operator models in the contract catalog.
package policy

import (
	"bytes"
	"embed"
	"text/template"
)

//go:embed modules/*.rego
var modules embed.FS
var fixed = template.Must(template.ParseFS(modules, "modules/*.rego"))

type Parameters struct{ MinimumGuestSVN uint32 }

func Render(module string, parameters Parameters) (string, error) {
	var rules bytes.Buffer
	err := fixed.ExecuteTemplate(&rules, module+".rego", parameters)
	return rules.String(), err
}
