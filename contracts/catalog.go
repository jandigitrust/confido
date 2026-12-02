// Package contracts owns the public versions and available appraisal providers.
package contracts

import (
	_ "embed"
	"encoding/json"
	"slices"
)

//go:embed capabilities.json
var catalogJSON []byte

type Selection struct {
	Context              string   `json:"context"`
	Profile              string   `json:"profile"`
	Model                string   `json:"model"`
	RequestVersion       int      `json:"request_version"`
	ConfigurationVersion int      `json:"configuration_version"`
	PolicyModule         string   `json:"policy_module"`
	Providers            []string `json:"providers"`
}

var catalog struct {
	Errors   []string    `json:"invocation_errors"`
	Contexts []Selection `json:"contexts"`
}

func init() {
	if err := json.Unmarshal(catalogJSON, &catalog); err != nil {
		panic(err)
	}
}
func Select(version int, model string, required []string) (Selection, error) {
	for _, item := range catalog.Contexts {
		if item.ConfigurationVersion != version {
			continue
		}
		if item.Model != model {
			return Selection{}, Fail("invalid_policy")
		}
		seen := map[string]bool{}
		for _, provider := range required {
			if seen[provider] || !slices.Contains(item.Providers, provider) {
				return Selection{}, Fail("unsupported_provider")
			}
			seen[provider] = true
		}
		item.Providers = slices.Clone(item.Providers)
		return item, nil
	}
	return Selection{}, Fail("unsupported_version")
}

// ErrorCode returns an ABI 3 category. Zero is reserved for completed operations.
func ErrorCode(kind string) uint32 {
	if i := slices.Index(catalog.Errors, kind); i >= 0 {
		return uint32(i + 1)
	}
	return uint32(slices.Index(catalog.Errors, "internal") + 1)
}

// BindingCapabilities returns independent discovery metadata for binding ABI 1.
// It is not an appraisal profile and does not change the ABI 3 error ordering.
func BindingCapabilities() json.RawMessage {
	var record struct {
		Binding json.RawMessage `json:"session_binding"`
	}
	if err := json.Unmarshal(catalogJSON, &record); err != nil {
		panic(err)
	}
	return record.Binding
}
