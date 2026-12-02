"""Exercise the installed SDK against the native library and real mTLS service."""
import asyncio
import ctypes
import gc
import weakref
import json
import ssl
import sys
from pathlib import Path

import httpx
from confido_client import (InvocationError, NativeEngine, admit_result, appraise_remote, collect_snapshot,
                            prepare_expectation, snapshot_request_from_wire, snapshot_profile)


def read(name):
    return Path(name).read_bytes()


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("unexpected admission")


def status(result):
    return result["claims"]["submods"]["SEVSNP"]["ear.status"]


async def main(library, endpoint):
    expected = json.loads(read("expectation"))
    selected = expected["context"]
    nonce, table, key = read("nonce"), read("table"), read("key")
    selection = (nonce, expected["material_sha256"], expected["model_sha256"])
    window = (expected["not_before"], expected["not_after"])
    request = snapshot_request_from_wire(selected, read("wire"), table, *selection)
    retained = prepare_expectation(selected, request, *selection, *window)
    rejected(snapshot_request_from_wire, "unknown", read("wire"), table, *selection)
    for weaker in ("attested-snapshot/1", "attested-snapshot/2"):
        if weaker != selected:
            rejected(prepare_expectation, weaker, request, *selection, *window)
            rejected(admit_result, read("token"), key, dict(expected, context=weaker, profile=snapshot_profile(weaker)))
    for path in Path(".").glob("weaker-*"):
        rejected(admit_result, path.read_bytes(), key, expected)
    token = read("token")
    damaged = bytearray(token)
    damaged[-10] ^= 1
    rejected(admit_result, bytes(damaged), key, expected)
    for field in ("profile", "request_sha256", "material_sha256", "model_sha256"):
        rejected(admit_result, token, key, dict(expected, **{field: "0"*64}))
    rejected(admit_result, token, key, dict(expected, not_after=0))
    negative = read("negative-request")
    applicable = prepare_expectation(selected, negative, *selection, *window)
    abandoned = NativeEngine(library, read("configuration"))
    lib, handle, reference = abandoned._lib, abandoned._handle, weakref.ref(abandoned)
    del abandoned
    gc.collect()
    assert reference() is None
    lib.confido_v3_engine_selection.argtypes = [ctypes.c_uint64, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
    out, size = ctypes.c_void_p(), ctypes.c_size_t()
    assert lib.confido_v3_engine_selection(handle, ctypes.byref(out), ctypes.byref(size)) == 10
    assert not out.value and size.value == 0
    tls = ssl.create_default_context(cafile="ca")
    tls.load_cert_chain("identity")
    with NativeEngine(library, read("configuration")) as engine:
        async with httpx.AsyncClient(verify=tls) as client:
            assert status(engine.appraise(request, key, retained)) == "affirming"
            assert status(engine.appraise(request, key, retained, attempt_id=1)) == "affirming"
            try:
                engine.appraise(request, key, retained, attempt_id=1)
            except InvocationError as error:
                assert error.kind == "invalid_input"
            else:
                raise AssertionError("completed attempt ID reused")
            wrong = json.loads(request)
            wrong["model_sha256"] = "f"*64
            wrong_request = json.dumps(wrong).encode()
            attempt = prepare_expectation(selected, wrong_request, nonce, selection[1], wrong["model_sha256"], *window)
            try:
                engine.appraise(wrong_request, key, attempt)
            except InvocationError as error:
                assert error.kind == "invalid_policy"
            else:
                raise AssertionError("selection mismatch accepted")
            try:
                await appraise_remote(client, endpoint, wrong_request, key, attempt)
            except InvocationError as error:
                assert error.kind == "invalid_policy"
            else:
                raise AssertionError("remote selection mismatch accepted")
            collected = await collect_snapshot(selected, client, endpoint.replace("/v4/appraise", "/tee-report"),
                                         table, *selection)
            attempt = prepare_expectation(selected, collected, *selection, *window)
            assert status(await appraise_remote(client, endpoint, collected, key, attempt)) == "affirming"
            assert status(engine.appraise(negative, key, applicable)) == "contraindicated"
            assert status(await appraise_remote(client, endpoint, negative, key, applicable)) == "contraindicated"
            Path("python-result").write_text(json.dumps({"request_sha256": attempt["request_sha256"],
                "context": selected, "native": "affirming", "mtls": "affirming", "negative": "contraindicated"}))


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:]))
