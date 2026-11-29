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
