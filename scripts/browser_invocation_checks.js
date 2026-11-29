/** Exercise the shared invocation contract through the built WASM SDK. */
async input => {
  const sdk = await import('./sdk/confido.js');
  await sdk.default();
  const request = sdk.decode(input.request);
  const envelope = JSON.parse(new TextDecoder().decode(request));
  const bytes = ['report', 'amd_chain', 'vcek', 'reference'].map(key => sdk.decode(envelope.inputs[key]));
  const policy = sdk.decode(envelope.policy);
  const nonce = sdk.decode(envelope.context.expected_nonce_base64);
  const at = envelope.context.evaluation_unix_seconds;
  const direct = sdk.verify(...bytes, policy, nonce, at);
  const encoded = value => new TextEncoder().encode(JSON.stringify(value));
  const failures = [];
  const rejected = (kind, invoke) => {
    try {
      invoke();
      throw Error(`Expected ${kind}`);
    } catch (error) {
      if (!(error instanceof Error) || error.kind !== kind) throw error;
      if (String(error).includes('PRIVATE_')) throw Error('Private diagnostic escaped');
      failures.push(kind);
    }
  };
  rejected('invalid_input', () => sdk.verify_request_json(new TextEncoder().encode('PRIVATE_BAD_INPUT')));
  rejected('invalid_input', () => sdk.verify_request_json(encoded({...envelope, policy: '%%%%'})));
  rejected('invalid_context', () => sdk.verify_request_json(encoded({...envelope, context: null})));
  rejected('unsupported_version', () => sdk.verify_request_json(encoded({...envelope, schema_version: 99})));
  // Keep the integer token exact rather than round it through a JavaScript number.
  const hugeVersion = new TextEncoder().encode('{"schema_version":18446744073709551616}');
  rejected('unsupported_version', () => sdk.verify_request_json(hugeVersion));
  rejected('unsupported_version', () => sdk.verify_request_json(encoded({
    ...envelope, policy: sdk.encode(hugeVersion),
  })));
  rejected('invalid_policy', () => sdk.verify_request_json(encoded({
    ...envelope, policy: sdk.encode(new TextEncoder().encode('PRIVATE_BAD_POLICY')),
  })));
  const unsupportedPolicy = JSON.parse(new TextDecoder().decode(policy));
  unsupportedPolicy.profile = 'unsupported/99';
  rejected('unsupported_profile', () => sdk.verify_request_json(encoded({
    ...envelope, policy: sdk.encode(encoded(unsupportedPolicy)),
  })));
  rejected('resource_limit', () => sdk.verify(new Uint8Array(4 * 1024 * 1024 + 1),
    ...bytes.slice(1), policy, nonce, at));
  const maxRequestBytes = 16 * 1024 * 1024;
  const oversized = new Uint8Array(maxRequestBytes + 1);
  // Generated wasm-bindgen copying reads .length. The guard must reject the
  // real byte length before this observable copy attempt, without a WASM OOM.
  Object.defineProperty(oversized, 'length', {
    get() { throw Error('Request reached wasm-bindgen copying'); },
  });
  rejected('resource_limit', () => sdk.verify_request_json(oversized));
  rejected('invalid_input', () => sdk.verify_request_json(oversized.subarray(0, maxRequestBytes)));
  try {
    sdk.verify_request_json([]);
    throw Error('Expected TypeError for a non-byte request');
  } catch (error) {
    if (!(error instanceof TypeError)) throw error;
  }
  rejected('invalid_context', () => sdk.verify(...bytes, policy, nonce.slice(1), at));
  for (const time of [NaN, Infinity, -Infinity, 0.5, -1, 253402300800, Number.MAX_SAFE_INTEGER + 1]) {
    rejected('invalid_context', () => sdk.verify(...bytes, policy, nonce, time));
  }
  const negative = sdk.verify_request_json(encoded({
    ...envelope, context: {...envelope.context, expected_nonce_base64: sdk.encode(new Uint8Array(32))},
  }));
  return {
    direct, envelope: sdk.verify_request_json(request), support: sdk.supported_profiles(),
    negativeStatus: negative.status, negativeReason: negative.reason, failures,
  };
}
