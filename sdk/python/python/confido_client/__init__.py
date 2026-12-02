"""Snapshot collection, native/service appraisal and independent EAR admission."""
import asyncio
import base64
import hashlib
import ctypes
import weakref
import json
import time
import itertools
from functools import lru_cache
from urllib.parse import urlsplit
from ._native import snapshot_profile, build_info as _info, admit_result as _admit, snapshot_request_from_wire as _request, prepare_expectation as _prepare, __version__

MAX_BYTES = 16 * 1024 * 1024


def admit_result(token, verifier_key, expectation, observed_at=None):
    """Authenticate original signed bytes against independently retained context."""
    if len(token) > MAX_BYTES:
        raise ValueError("EAR size limit")
    return json.loads(_admit(token, verifier_key, json.dumps(expectation), int(time.time()) if observed_at is None else observed_at))


ERROR_KINDS = ('invalid_input', 'invalid_context', 'invalid_policy', 'invalid_configuration', 'invalid_material', 'unsupported_profile', 'unsupported_version', 'unsupported_provider', 'not_initialized', 'closed', 'capacity', 'deadline', 'cancelled', 'resource_limit', 'unauthorized', 'transport', 'internal')
class InvocationError(ValueError):
    def __init__(self, kind):
        self.kind = kind if kind in ERROR_KINDS else "internal"
        super().__init__("appraisal invocation failed: " + self.kind)

def _status(code):
    if code:
        raise InvocationError(ERROR_KINDS[code-1] if 1 <= code <= len(ERROR_KINDS) else "internal")

def _request_identity(request, expectation):
    if len(request) > MAX_BYTES:
        raise InvocationError("resource_limit")
    if hashlib.sha256(request).hexdigest() != expectation.get("request_sha256"):
        raise InvocationError("invalid_context")

def _endpoint(endpoint):
    try:
        url = urlsplit(endpoint)
        if url.scheme == "https" and url.hostname and url.username is None and url.password is None and not url.fragment:
            return
    except ValueError:
        pass
    raise InvocationError("invalid_input")

@lru_cache(maxsize=None)
def _runtime(path):
    return ctypes.CDLL(path)

class NativeEngine:
    """In-process Go C ABI 3. Library remains loaded for the process lifetime."""
    _attempts = itertools.count(1 << 63)

    def __init__(self, library_path, configuration):
        self._handle = 0
        self._lib = lib = _runtime(str(library_path))
        ptr, size = ctypes.c_void_p, ctypes.c_size_t
        lib.confido_abi_version.restype = ctypes.c_uint32
        if lib.confido_abi_version() != 3:
            raise InvocationError("unsupported_version")
        lib.confido_v3_runtime_init.restype = ctypes.c_uint32
        lib.confido_v3_engine_new.argtypes = [ptr, size, ctypes.POINTER(ctypes.c_uint64)]
        lib.confido_v3_engine_new.restype = ctypes.c_uint32
        lib.confido_v3_engine_verify.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32, ptr, size, ctypes.POINTER(ptr), ctypes.POINTER(size)]
        lib.confido_v3_engine_verify.restype = ctypes.c_uint32
        lib.confido_v3_buffer_free.argtypes = [ptr]
        lib.confido_v3_engine_close.argtypes = [ctypes.c_uint64]
        lib.confido_v3_engine_cancel.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        _status(lib.confido_v3_runtime_init())
        if len(configuration) > MAX_BYTES:
            raise InvocationError("resource_limit")
        handle = ctypes.c_uint64()
        _status(lib.confido_v3_engine_new(configuration, len(configuration), ctypes.byref(handle)))
        self._handle = handle.value
        self._finalizer = weakref.finalize(self, lib.confido_v3_engine_close, self._handle)

    def cancel(self, attempt_id):
        _status(self._lib.confido_v3_engine_cancel(self._handle, attempt_id))

    def appraise(self, request, verifier_key, expectation, *, attempt_id=None, budget_ms=30000):
        if attempt_id is None:
            attempt_id = next(self._attempts)
            if attempt_id >= 2**64:
                raise InvocationError("resource_limit")
        elif not isinstance(attempt_id, int) or not 0 < attempt_id < 2**63:
            raise InvocationError("invalid_input")
        if not isinstance(budget_ms, int) or not 0 < budget_ms <= 120000:
            raise InvocationError("invalid_input")
        _request_identity(request, expectation)
        out, length = ctypes.c_void_p(), ctypes.c_size_t()
        code = self._lib.confido_v3_engine_verify(self._handle, attempt_id, budget_ms, request, len(request), ctypes.byref(out), ctypes.byref(length))
        try:
            _status(code)
            if not out.value or length.value > MAX_BYTES:
                raise InvocationError("internal")
            token = ctypes.string_at(out, length.value)
        finally:
            self._lib.confido_v3_buffer_free(out)
        return admit_result(token, verifier_key, expectation)

    def close(self):
        self._finalizer()
        self._handle = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


async def appraise_remote(client, endpoint, request, verifier_key, expectation, *, budget_ms=30000):
    """Use a caller-owned httpx.AsyncClient on asyncio, retaining its TLS policy."""
    _endpoint(endpoint)
    _request_identity(request, expectation)
    token = await _post(client, endpoint, budget_ms, content=request, headers={"Content-Type": "application/json"})
    return admit_result(token, verifier_key, expectation)

async def _post(client, endpoint, budget_ms, **kwargs):
    import httpx
    if not isinstance(budget_ms, int) or not 0 < budget_ms <= 120000:
        raise InvocationError("invalid_input")
    if not isinstance(client, httpx.AsyncClient):
        raise InvocationError("invalid_configuration")
    seconds = budget_ms / 1000
    end = time.monotonic() + seconds
    limits = {name: min(value, seconds) if value is not None else seconds
              for name, value in client.timeout.as_dict().items()}
    timeout = httpx.Timeout(**limits)
    try:
        # asyncio cancels the pending HTTPX operation, including connect, write,
        # response headers and body reads, without closing the caller's client.
        async with asyncio.timeout(seconds):
            async with client.stream("POST", endpoint, follow_redirects=False, timeout=timeout, **kwargs) as response:
                success = response.is_success
                limit = MAX_BYTES if success else 4096
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    if time.monotonic() >= end:
                        raise InvocationError("deadline")
                    if len(chunk) > limit - len(body):
                        raise InvocationError("resource_limit")
                    body.extend(chunk)
                if time.monotonic() >= end:
                    raise InvocationError("deadline")
                if not success:
                    try:
                        kind = json.loads(body)["kind"]
                    except (ValueError, KeyError, TypeError):
                        kind = "transport"
                    raise InvocationError(kind if kind in ERROR_KINDS else "transport")
                return bytes(body)
    except (TimeoutError, httpx.TimeoutException):
        raise InvocationError("deadline") from None
    except httpx.HTTPError:
        raise InvocationError("transport") from None


__all__ = ["InvocationError", "collect_snapshot", "snapshot_profile", "NativeEngine", "appraise_remote", "admit_result", "build_info", "snapshot_request_from_wire", "prepare_expectation", "__version__"]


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


async def collect_snapshot(context, client, endpoint, certificate_table, nonce, material_sha256, model_sha256, *, budget_ms=30000):
    """Collect wire-v1 evidence using the caller's challenge and HTTPS client."""
    snapshot_profile(context)
    _endpoint(endpoint)
    if len(nonce) != 32:
        raise InvocationError("invalid_context")
    wire = await _post(client, endpoint, budget_ms, json={"nonce": base64.b64encode(nonce).decode("ascii")})
    return snapshot_request_from_wire(context, bytes(wire), certificate_table, nonce,
                                      material_sha256, model_sha256)
