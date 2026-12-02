package veraison

import "github.com/veraison/services/plugin"

// registry supplies one statically linked plugin to VTS's normal manager
// interface. No runtime discovery, provisioning or operator policy switching.
type Registry[T plugin.IPluggable] struct{ Value T }

func (r Registry[T]) Init(string, *plugin.RPCChannel[T]) error { return nil }
func (r Registry[T]) Close() error                             { return r.Value.Fini() }
func (r Registry[T]) GetRegisteredAttestationSchemes() []string {
	return []string{r.Value.GetAttestationScheme()}
}
func (r Registry[T]) GetRegisteredMediaTypesByCategory(category string) []string {
	return r.Value.GetSupportedMediaTypes()[category]
}
func (r Registry[T]) GetRegisteredMediaTypes() []string {
	var result []string
	for _, values := range r.Value.GetSupportedMediaTypes() {
		result = append(result, values...)
	}
	return result
}
func (r Registry[T]) IsRegisteredMediaType(mediaType string) bool {
	for _, value := range r.GetRegisteredMediaTypes() {
		if value == mediaType {
			return true
		}
	}
	return false
}
func (r Registry[T]) LookupByName(name string) (T, error) {
	if name == r.Value.GetName() {
		return r.Value, nil
	}
	var zero T
	return zero, plugin.ErrNotFound
}
func (r Registry[T]) LookupByAttestationScheme(name string) (T, error) {
	if name == r.Value.GetAttestationScheme() {
		return r.Value, nil
	}
	var zero T
	return zero, plugin.ErrNotFound
}
func (r Registry[T]) LookupByMediaType(mediaType string) (T, error) {
	if r.IsRegisteredMediaType(mediaType) {
		return r.Value, nil
	}
	var zero T
	return zero, plugin.ErrNotFound
}
