package veraison

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Exercise the installed C shared library from a separate native host process,
// with no executables on PATH and no VTS/worker service available.
func TestInstalledLibrary(t *testing.T) {
	dir := t.TempDir()
	library := filepath.Join(dir, "libconfido.so")
	build := exec.Command("go", "build", "-mod=readonly", "-buildmode=c-shared", "-o", library, "./cmd/confido-native")
	if build.Run() != nil {
		t.Fatal("native library build failed")
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.Import(private)
	if err != nil {
		t.Fatal("JWK failed")
	}
	bytes, err := json.Marshal(key)
	if err != nil {
		t.Fatal("key serialization failed")
	}
	keyPath := filepath.Join(dir, "ear.jwk")
	if os.WriteFile(keyPath, bytes, 0600) != nil {
		t.Fatal("key file failed")
	}
	requestPath := filepath.Join(dir, "request.json")
	if os.WriteFile(requestPath, fixture(t), 0600) != nil {
		t.Fatal("fixture install failed")
	}
	script := `import ctypes as c,sys,json,base64,concurrent.futures
lib=c.CDLL(sys.argv[1]); ptr=c.c_void_p; size=c.c_size_t
assert lib.confido_abi_version()==1
lib.confido_engine_new.argtypes=[ptr,size];lib.confido_engine_new.restype=c.c_uint64
lib.confido_engine_verify.argtypes=[c.c_uint64,ptr,size,c.POINTER(ptr),c.POINTER(size)]
lib.confido_engine_verify.restype=c.c_uint32
lib.confido_engine_close.argtypes=[c.c_uint64];lib.confido_buffer_free.argtypes=[ptr]
key=open(sys.argv[2],'rb').read();request=open(sys.argv[3],'rb').read()
handle=lib.confido_engine_new(key,len(key));assert handle
def call(raw):
 out=ptr();n=size();status=lib.confido_engine_verify(handle,raw,len(raw),c.byref(out),c.byref(n))
 try: result=c.string_at(out,n.value) if out.value else b''
 finally: lib.confido_buffer_free(out)
 return status,json.loads(result) if result else None
status,result=call(request);assert status==0 and result['status']=='verified'
negative=json.loads(request);negative['context']['expected_nonce_base64']=base64.b64encode(bytes(32)).decode()
negative=json.dumps(negative).encode()
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
 results=list(pool.map(call,[request,negative,request,negative]))
assert [r[1]['status'] for r in results]==['verified','invalid_evidence','verified','invalid_evidence']
status,error=call(b'{}');assert status==1 and error['kind']=='invalid_input'
lib.confido_engine_close(handle)
out=ptr();n=size();assert lib.confido_engine_verify(handle,request,len(request),c.byref(out),c.byref(n))==7
`
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("Python test host missing")
	}
	command := exec.Command(python, "-c", script, library, keyPath, requestPath)
	command.Env = append(os.Environ(), "PATH=/no-worker-executables")
	if command.Run() != nil {
		t.Fatal("installed native library host failed")
	}
}
