package veraison

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/ear"
	"github.com/veraison/services/vts/earsigner"
)

// Test the actual C ABI in an independent host, outside the checkout with an
// empty executable PATH. No worker or VTS daemon is available.
func TestInstalledLibrary(t *testing.T) {
	dir := t.TempDir()
	library := filepath.Join(dir, "libconfido.so")
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-buildmode=c-shared", "-o", library, "./cmd/confido-native")
	if build.Run() != nil {
		t.Fatal("C library build")
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("key generation")
	}
	key, _ := jwk.Import(private)
	keyJSON, _ := json.Marshal(key)
	signer := &earsigner.JWT{}
	if signer.Init(earsigner.Cfg{Alg: "EdDSA"}, keyJSON) != nil {
		t.Fatal("signer")
	}
	engine, err := New(signer, configFixture(t, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	files := map[string][]byte{
		"config.json":  encode(map[string]json.RawMessage{"key": keyJSON, "admission": configFixture(t, 0)}),
		"request.json": encode(requestFixture(t, engine)),
	}
	for name, data := range files {
		if os.WriteFile(filepath.Join(dir, name), data, 0600) != nil {
			t.Fatal("fixture install")
		}
	}
	script := `import ctypes as c,sys,json,base64,concurrent.futures,pathlib
lib=c.CDLL(sys.argv[1]); ptr=c.c_void_p; size=c.c_size_t
assert lib.confido_abi_version()==2
assert lib.confido_v2_runtime_init()==0
lib.confido_v2_engine_new.argtypes=[ptr,size];lib.confido_v2_engine_new.restype=c.c_uint64
lib.confido_v2_engine_verify.argtypes=[c.c_uint64,ptr,size,c.POINTER(ptr),c.POINTER(size)]
lib.confido_v2_engine_verify.restype=c.c_uint32
lib.confido_v2_engine_selection.argtypes=[c.c_uint64,c.POINTER(ptr),c.POINTER(size)]
lib.confido_v2_engine_close.argtypes=[c.c_uint64];lib.confido_v2_buffer_free.argtypes=[ptr]
config=pathlib.Path('config.json').read_bytes();request=pathlib.Path('request.json').read_bytes()
handle=lib.confido_v2_engine_new(config,len(config));assert handle
out=ptr();n=size();assert lib.confido_v2_engine_selection(handle,c.byref(out),c.byref(n))==0
try: selection=json.loads(c.string_at(out,n.value))
finally: lib.confido_v2_buffer_free(out)
assert selection['material_sha256']==json.loads(request)['material_sha256']
def call(raw):
 out=ptr();n=size();status=lib.confido_v2_engine_verify(handle,raw,len(raw),c.byref(out),c.byref(n))
 try: result=c.string_at(out,n.value) if out.value else b''
 finally: lib.confido_v2_buffer_free(out)
 return status,result
def tier(result):
 claims=json.loads(base64.urlsafe_b64decode(result.split(b'.')[1]+b'==='))
 return claims['submods']['SEVSNP']['ear.status']
negative=json.loads(request);negative['nonce']=base64.b64encode(bytes(64)).decode();negative=json.dumps(negative).encode()
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool: results=list(pool.map(call,[request,negative,request,negative]))
assert all(status==0 for status,_ in results)
assert [tier(raw) for _,raw in results]==['affirming','contraindicated','affirming','contraindicated']
pathlib.Path('positive.jwt').write_bytes(results[0][1]);pathlib.Path('negative.jwt').write_bytes(results[1][1])
status,error=call(b'{}');assert status==1 and json.loads(error)['kind']=='unsupported_version'
# Race close with callers; every call either completes or observes removal.
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
 pending=[pool.submit(call,request) for _ in range(8)]
 lib.confido_v2_engine_close(handle)
 assert all(f.result()[0] in (0,7) for f in pending)
lib.confido_v2_engine_close(handle)
assert call(request)[0]==7
`
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("Python host")
	}
	command := exec.CommandContext(t.Context(), python, "-c", script, library)
	command.Dir = dir
	command.Env = append(os.Environ(), "PATH=/no-worker-executables")
	if command.Run() != nil {
		t.Fatal("installed C host")
	}
	alg, pub, _ := signer.GetEARSigningPublicKey()
	for _, name := range []string{"positive.jwt", "negative.jwt"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal("installed result")
		}
		var result ear.AttestationResult
		if result.Verify(raw, alg, pub) != nil {
			t.Fatal("installed signature")
		}
	}
}
