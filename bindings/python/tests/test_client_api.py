"""v0.3 public role and failure contracts. Real Go EAR coverage lives in Go interop."""
import unittest
import confido_client as sdk

class ResultAPI(unittest.TestCase):
    def test_invalid_token_is_not_a_negative_appraisal(self):
        with self.assertRaises(ValueError):
            sdk.admit_result(b'invalid', bytes(32), {})

    def test_no_legacy_evidence_appraiser(self):
        for name in ('verify', 'verify_request_json', 'inspect_requirements', 'appraise', 'Session'):
            self.assertFalse(hasattr(sdk, name), name)

    def test_explicit_native_library_has_no_fallback(self):
        with self.assertRaises(OSError):
            sdk.NativeEngine('/missing/confido/library.so', b'{}')
