package veraison

import "github.com/veraison/services/plugin"

// registry supplies one statically linked plugin to VTS's normal manager
// interface. No runtime discovery, provisioning or operator policy switching.
type registry[T plugin.IPluggable] struct{ value T }

func (r registry[T]) Init(string, *plugin.RPCChannel[T]) error { return nil }
func (r registry[T]) Close() error                             { return r.value.Fini() }
func (r registry[T]) GetRegisteredAttestationSchemes() []string {
	return []string{r.value.GetAttestationScheme()}
}
func (r registry[T]) GetRegisteredMediaTypesByCategory(category string) []string {
	return r.value.GetSupportedMediaTypes()[category]
}
func (r registry[T]) GetRegisteredMediaTypes() []string {
	var result []string
	for _, values := range r.value.GetSupportedMediaTypes() {
		result = append(result, values...)
	}
	return result
}
func (r registry[T]) IsRegisteredMediaType(mediaType string) bool {
	for _, value := range r.GetRegisteredMediaTypes() {
		if value == mediaType {
			return true
		}
	}
	return false
}
func (r registry[T]) LookupByName(name string) (T, error) {
	if name == r.value.GetName() {
		return r.value, nil
	}
	var zero T
	return zero, plugin.ErrNotFound
}
func (r registry[T]) LookupByAttestationScheme(name string) (T, error) {
	if name == r.value.GetAttestationScheme() {
		return r.value, nil
	}
	var zero T
	return zero, plugin.ErrNotFound
}
func (r registry[T]) LookupByMediaType(mediaType string) (T, error) {
	if r.IsRegisteredMediaType(mediaType) {
		return r.value, nil
	}
	var zero T
	return zero, plugin.ErrNotFound
}

type pluginInfo struct{ name string }

func (p pluginInfo) Init(*plugin.Parameters) error { return nil }
func (p pluginInfo) Fini() error                   { return nil }
func (p pluginInfo) GetName() string               { return p.name }
func (p pluginInfo) GetAttestationScheme() string  { return schemeName }
func (p pluginInfo) GetSupportedMediaTypes() map[string][]string {
	return map[string][]string{"verification": {mediaType}}
}
