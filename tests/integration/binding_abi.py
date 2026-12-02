"""Independent installed C ABI host. Uses only stdlib; no appraisal setup."""
import concurrent.futures
import ctypes as c
import json
from pathlib import Path
import sys

lib = c.CDLL(sys.argv[1])
f = json.loads(Path(sys.argv[2]).read_text())
ptr, size, handle = c.c_void_p, c.c_size_t, c.c_uint64
assert lib.confido_binding_abi_version() == 1
lib.confido_binding_v1_new.argtypes = [ptr, size, c.POINTER(handle)]
lib.confido_binding_v1_new.restype = c.c_uint32
lib.confido_binding_v1_capabilities.argtypes = [c.POINTER(ptr), c.POINTER(size)]
lib.confido_binding_v1_capabilities.restype = c.c_uint32
lib.confido_binding_v1_close.argtypes = [handle]
lib.confido_binding_v1_close.restype = None
lib.confido_binding_v1_buffer_free.argtypes = [ptr]
lib.confido_binding_v1_buffer_free.restype = None
for name in ('prepare', 'complete'):
    method = getattr(lib, 'confido_binding_v1_' + name)
    method.argtypes = [handle, ptr, size, c.POINTER(ptr), c.POINTER(size)]
    method.restype = c.c_uint32


def take(code, out, length):
    try:
        if code:
            assert not out.value and length.value == 0
            return code, None
        assert out.value and 0 < length.value <= 1048576
        return code, json.loads(c.string_at(out, length.value))
    finally:
        lib.confido_binding_v1_buffer_free(out)


def new(config):
    raw = json.dumps(config).encode()
    h = handle(123)
    code = lib.confido_binding_v1_new(raw, len(raw), c.byref(h))
    return code, h


out, length = ptr(123), size(123)
code = lib.confido_binding_v1_capabilities(c.byref(out), c.byref(length))
_, metadata = take(code, out, length)
assert metadata['status'] == 'implemented'
assert metadata['c_abi_version'] == 1
assert not metadata['tee_provenance']
assert metadata['protocol']['id'] == 'confido-binding-fixture-v1'
code, h = new(f['configuration'])
assert code == 0 and h.value
# No confido_v3_runtime_init, signing private key, CoRIM or TEE input was supplied.


def call(operation, value=None, raw=None, count=None, selected=h):
    raw = json.dumps(value).encode() if raw is None else raw
    out, length = ptr(123), size(123)
    code = getattr(lib, 'confido_binding_v1_' + operation)(
        selected, raw, len(raw) if count is None else count, c.byref(out), c.byref(length))
    return take(code, out, length)


code, plan = call('prepare', f['prepare'])
assert code == 0
assert plan['state'] == f['state']
assert plan['request_body'] == f['request_body']
assert plan['exporter']['context'] == f['exporter_context']
completion = {'state': plan['state'], 'tls': f['tls'], 'response': f['response']}
assert call('complete', completion) == (0, {'profile': 'confido-binding-fixture-v1'})
assert call('complete', completion) == (0, {'profile': 'confido-binding-fixture-v1'})
# Parallel native calls share configuration but never cache an attempt's verdict.
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    results = list(pool.map(lambda _: call('complete', completion), range(32)))
assert all(result == (0, {'profile': 'confido-binding-fixture-v1'}) for result in results)
changed = json.loads(json.dumps(completion))
changed['tls']['exporter'][0] ^= 1
assert call('complete', changed) == (9, None)
changed = json.loads(json.dumps(completion))
changed['tls']['peer_certificate_der'][0] ^= 1
assert call('complete', changed) == (9, None)
changed = json.loads(json.dumps(completion))
changed['tls']['negotiated_version'] = 771
assert call('complete', changed) == (4, None)
changed = json.loads(json.dumps(completion))
changed['response'] = []
assert call('complete', changed) == (6, None)
assert call('prepare', raw=b'null') == (5, None)
assert call('prepare', raw=b'{"origin":"x","origin":"y","challenge":[]}') == (5, None)
assert call('prepare', raw=None, value={}, count=1048577) == (11, None)
for key in ('profile', 'exporter_label'):
    bad = dict(f['configuration'], **{key: None})
    code, missing = new(bad)
    assert code == 2 and missing.value == 0
code, missing = new({'schema_version': 2})
assert code == 1 and missing.value == 0
lib.confido_binding_v1_close(h)
lib.confido_binding_v1_close(h)
assert call('prepare', f['prepare']) == (12, None)
lib.confido_binding_v1_buffer_free(None)
print('installed C ABI binding checks passed')
