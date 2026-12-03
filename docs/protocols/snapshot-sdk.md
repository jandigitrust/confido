# Public snapshot SDK

Choose the native trust context from local configuration before collecting a challenge.
All snapshot adapters require this argument. The previous implicit wire helper and
expectation format have been removed. Recreate expectations from the original
request and the caller's independent selection. The context fixes the producer
profile. The admitted CoRIM and model digests, 32-byte challenge, verifier public
key and local attempt window also come from the caller.

With a configured producer, mTLS verifier and operator-approved digests, the CLI
can collect and appraise a measured snapshot directly.

```sh
context=attested-snapshot/2
start=$(date +%s)
end=$((start + 120))
openssl rand -out nonce 32
confido-cli collect "$context" "$producer/tee-report" nonce table "$material" "$model" ca.pem identity.pem > request
confido-cli prepare "$context" request nonce "$material" "$model" "$start" "$end" > expectation
confido-cli appraise-remote "$verifier/v4/appraise" request verifier.pub expectation ca.pem identity.pem
```

For in-process appraisal use `confido-cli appraise-native libconfido.so configuration request verifier.pub expectation`.
The resulting projection includes the original signed EAR. Inspect its native submodule status
and trustworthiness vector before application use. An applicable negative is a completed appraisal.

In Python, use a caller-owned httpx.AsyncClient on asyncio configured for the target CA and client identity.

```python
from confido_client import appraise_remote, collect_snapshot, prepare_expectation

context = "attested-snapshot/2"
request = await collect_snapshot(context, client, producer_url, table, nonce, material, model)
attempt = prepare_expectation(context, request, nonce, material, model, start, end)
result = await appraise_remote(client, verifier_url, request, verifier_key, attempt)
```

Rust uses `SnapshotContext` with `collect_snapshot` or `snapshot_request_from_wire`,
then `Expectation::for_request`. JavaScript uses the same explicit context string with
`collect_snapshot` or `snapshot_request_from_wire`, followed by `prepare_expectation`, then `appraise_remote`.
The extension checks the chosen context against an independently retained expectation.
HTTPS client authentication depends on the host transport. A browser installation
supplies neither a workload TLS exporter nor a hardware identity to this SDK.

Select `attested-snapshot/3` and its independently approved model digest for full JAN replay and VCEK correspondence. [Exact profile and model pairs](../architecture.md)

Select `attested-snapshot/4` (`SnapshotContext::Platform` in Rust) for strict
replay and independently configured platform update/TCB/mitigation requirements.
Its schema-5 admission requires all platform parameters; the producer wire,
request-v4 and native ABI are unchanged. [Platform configuration](platform-policy.md).

For caller-owned Rust TLS settings, pass the configured `reqwest::ClientBuilder` to
`confido_client::HttpsClient::new(builder, Duration::from_secs(30))`. Rust's
`NativeEngine::appraise_attempt(id, budget_ms, request, key, expected)` and Python's
`engine.appraise(request, key, expectation, attempt_id=id, budget_ms=budget)`
expose relative budgets. Another caller thread can invoke `cancel(id)` while
that attempt is active. The [invocation contract](invocation.md) describes error
categories, execution limits and verifier-key rotation.

Python network calls must be awaited within the same asyncio event loop as the caller-owned AsyncClient. For a synchronous application, put the client and calls in one async main and run it with asyncio.run(main()). The in-process NativeEngine and result admission remain synchronous.
