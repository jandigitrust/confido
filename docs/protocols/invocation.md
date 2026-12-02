# Native and HTTPS invocation

One engine owns one immutable model/material selection. Applications call `verifier.InitializeRuntime()` before concurrent use. This disables payload diagnostics in the pinned Veraison process-global logger and leaves application loggers alone. `NewWithOptions` accepts an application-owned slog logger for fixed failure categories. The C runtime initialization makes the same pre-concurrency choice.

The generated header exposes ABI 3. All status-returning calls use zero for success. Nonzero values index the ordered `invocation_errors` array in the [catalog](../../contracts/capabilities.json), starting at one. Negative signed EARs are successful outputs.

| Call | Contract |
| --- | --- |
| confido_abi_version, confido_v3_runtime_init | Check generation and initialize before admission |
| confido_v3_engine_new(bytes, size, handle_out) | Admit JSON containing a private Ed25519 signing JWK at key and the approved configuration at admission |
| confido_v3_engine_selection(handle, out, size_out) | Return discovery metadata for comparison with independent selection |
| confido_v3_engine_verify(handle, attempt_id, budget_ms, bytes, size, out, size_out) | Supply a nonzero ID unique among active attempts and a relative budget of 1–120000 ms |
| confido_v3_engine_cancel(handle, attempt_id) | Cancel a registered active call, return invalid_input for an unknown/completed ID |
| confido_v3_engine_close(handle) | Remove the handle and drain admitted work. Repeated close is harmless |
| confido_v3_buffer_free(out) | Release a returned allocation exactly once. Accepts null |

The host owns valid input spans and writable output slots until return. Verify and selection initialize output slots to null/zero. A successful caller copies its output and frees the allocation. The Go shared runtime must stay loaded for process lifetime.

The default Go/C operation budget is 30 seconds with 16 simultaneous calls. Service defaults to four. Configured engines allow 1–256 calls and up to 120 seconds. Excess work returns capacity immediately. The effective deadline is the earlier of caller and engine limits. Cryptography and store operations may finish after cancellation; the engine observes cancellation at boundaries, discards late results and keeps the slot until work returns. A successful close drains these operations. Rust and Python expose application-supplied attempt IDs and cancellation for synchronous calls running on another thread. The caller retains its separate expectation/time window.

The Confido synchronous JSON facade serves one selection, using TLS 1.3 client authentication. GET /v3/selection or /v4/selection describes it. POST /v3/appraise or /v4/appraise accepts original request bytes. A different selected context fails explicitly. This facade has its own request/nonce mapping. Standard Veraison challenge-response requires a separate qualified adapter.

HTTP 200 carries application/ear+jwt. JSON errors carry a catalog kind. Malformed input and selection mismatch use 400, unsupported context/version 422, capacity 503, deadline 504, cancellation 408, size 413 and internal failure 500. A removed native handle reports closed. Retired routes use 410. Connection and TLS failures may occur before an HTTP response. Native errors use fixed categories without diagnostic payloads. Snapshot clients require HTTPS, refuse redirects, bound request and response sizes and apply deadlines. Python accepts a relative budget_ms and preserves shorter caller socket timeouts. Its synchronous httpx adapter checks elapsed time between chunks and at completion. Browser fetch accepts budgetMs and a caller AbortSignal. Rust constructs HttpsClient from a caller TLS builder with redirects disabled and a bounded overall timeout.

Verifier signing authority and transport identities are independent. The caller pins one Ed25519 verification key per attempt. Key/profile rotation uses a separately approved immutable selection and key for new attempts; active attempts keep their original pin through expiry. Token key locators never configure a trust root. The Go API accepts an application signer implementing the upstream EAR signer contract.
