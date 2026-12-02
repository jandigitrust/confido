"""v0.3: explicit native/service evidence appraisal and independent EAR admission.

Legacy verify, PreparedVerifier, appraise(origin, policy) and peer-authenticated
sessions are retired. This API grants no connection or traffic authorization.
"""
import base64
import hashlib
import ctypes
import weakref
import json
import time
from urllib.parse import urlsplit
from ._native import snapshot_profile, build_info as _info, admit_result as _admit, snapshot_request_from_wire as _request, prepare_expectation as _prepare, __version__

MAX_BYTES = 16 * 1024 * 1024


def admit_result(token, verifier_key, expectation, observed_at=None):
    """Authenticate original signed bytes against independently retained context."""
    if len(token) > MAX_BYTES:
        raise ValueError("EAR size limit")
    return json.loads(_admit(token, verifier_key, json.dumps(expectation), int(time.time()) if observed_at is None else observed_at))


class NativeEngine:
    """In-process Go C ABI 2. Library remains loaded for the process lifetime."""
    _runtimes = []

    def __init__(self, library_path, configuration):
        self._handle = 0
        self._lib = lib = ctypes.CDLL(str(library_path))
        self._runtimes.append(lib)
        ptr, size = ctypes.c_void_p, ctypes.c_size_t
        lib.confido_abi_version.restype = ctypes.c_uint32
        lib.confido_v2_runtime_init.restype = ctypes.c_uint32
        lib.confido_v2_engine_new.argtypes = [ptr, size]
        lib.confido_v2_engine_new.restype = ctypes.c_uint64
        lib.confido_v2_engine_verify.argtypes = [ctypes.c_uint64, ptr, size, ctypes.POINTER(ptr), ctypes.POINTER(size)]
        lib.confido_v2_engine_verify.restype = ctypes.c_uint32
        lib.confido_v2_buffer_free.argtypes = [ptr]
        lib.confido_v2_engine_close.argtypes = [ctypes.c_uint64]
        if lib.confido_abi_version() != 2 or lib.confido_v2_runtime_init() != 0:
            raise ValueError("unsupported native runtime")
        if len(configuration) > MAX_BYTES:
            raise ValueError("configuration size limit")
        self._handle = lib.confido_v2_engine_new(configuration, len(configuration))
        if not self._handle:
            raise ValueError("native admission failed")
        self._finalizer = weakref.finalize(self, lib.confido_v2_engine_close, self._handle)

    def appraise(self, request, verifier_key, expectation):
        if len(request) > MAX_BYTES or hashlib.sha256(request).hexdigest() != expectation["request_sha256"]:
            raise ValueError("request size or identity mismatch")
        out, length = ctypes.c_void_p(), ctypes.c_size_t()
        code = self._lib.confido_v2_engine_verify(self._handle, request, len(request), ctypes.byref(out), ctypes.byref(length))
        try:
            if code != 0 or not out.value or length.value > MAX_BYTES:
                raise ValueError("native invocation failed")
            token = ctypes.string_at(out, length.value)
        finally:
            self._lib.confido_v2_buffer_free(out)
        return admit_result(token, verifier_key, expectation)

    def close(self):
        self._finalizer()
        self._handle = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def appraise_remote(client, endpoint, request, verifier_key, expectation):
    """Use a caller-owned httpx client (including mTLS and deadline configuration)."""
    url = urlsplit(endpoint)
    if url.scheme != "https" or url.username or url.password or url.fragment:
        raise ValueError("explicit HTTPS verifier endpoint required")
    if len(request) > MAX_BYTES or hashlib.sha256(request).hexdigest() != expectation["request_sha256"]:
        raise ValueError("request size or identity mismatch")
    with client.stream("POST", endpoint, content=request, headers={"Content-Type": "application/json"}, follow_redirects=False) as response:
        response.raise_for_status()
        token = bytearray()
        for part in response.iter_bytes():
            if len(token) + len(part) > MAX_BYTES:
                raise ValueError("response size limit")
            token.extend(part)
    return admit_result(bytes(token), verifier_key, expectation)


__all__ = ["collect_snapshot", "snapshot_profile", "NativeEngine", "appraise_remote", "admit_result", "build_info", "snapshot_request_from_wire", "prepare_expectation", "__version__"]


def snapshot_request_from_wire(context, response, certificate_table, nonce, material_sha256, model_sha256):
    """Unsigned wire conversion; selected nonce/material/model are caller owned."""
    if len(response) > MAX_BYTES or len(certificate_table) > MAX_BYTES or len(nonce) != 32:
        raise ValueError("wire input size/context limit")
    return bytes(_request(context, response, certificate_table, nonce, material_sha256, model_sha256))


def prepare_expectation(context, request, nonce, material_sha256, model_sha256, not_before, not_after):
    if len(request) > MAX_BYTES or len(nonce) != 32:
        raise ValueError("request size/context limit")
    return json.loads(_prepare(context, request, nonce, material_sha256, model_sha256, not_before, not_after))


def build_info():
    return json.loads(_info())

def collect_snapshot(context, client, endpoint, certificate_table, nonce, material_sha256, model_sha256):
    """Collect wire-v1 evidence using the caller's challenge and HTTPS client."""
    snapshot_profile(context)
    url = urlsplit(endpoint)
    if url.scheme != "https" or url.username or url.password or url.fragment or len(nonce) != 32:
        raise ValueError("invalid producer endpoint or challenge")
    with client.stream("POST", endpoint, json={"nonce": base64.b64encode(nonce).decode("ascii")},
                       follow_redirects=False) as response:
        response.raise_for_status()
        wire = bytearray()
        for chunk in response.iter_bytes():
            if len(wire) + len(chunk) > MAX_BYTES:
                raise ValueError("producer response size limit")
            wire.extend(chunk)
    return snapshot_request_from_wire(context, bytes(wire), certificate_table, nonce,
                                      material_sha256, model_sha256)
