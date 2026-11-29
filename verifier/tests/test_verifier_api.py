"""Installed-wheel boundaries; no network or hardware required."""

import base64
import hashlib
import json
import unittest
from importlib.metadata import version
from pathlib import Path

import confido_client as verifier

POLICY = (
    Path(__file__).resolve().parent / "fixtures/verifier-policy-v2.json"
).read_bytes()
SIGNED = (Path(__file__).resolve().parent / "fixtures/sdk-synthetic-request.json").read_bytes()


class VerifierTests(unittest.TestCase):
    def call(self, report=b"", nonce=bytes(32), at=1750000000):
        return verifier.verify(report, b"", b"", b"", POLICY, nonce, at)

    def test_unified_sdk_exposes_offline_and_live_entry_points(self):
        self.assertTrue(callable(verifier.verify))
        self.assertTrue(callable(verifier.appraise))
        self.assertTrue(callable(verifier.inspect_requirements))
        for name in (
            "connect_py",
            "discover_py",
            "appraise_offline_py",
            "request",
            "AttestedSession",
        ):
            self.assertFalse(hasattr(verifier, name))
        self.assertEqual(verifier.__version__, version("confido-client"))

    def test_build_metadata_is_separate_from_result(self):
        info = verifier.build_info()
        self.assertEqual(info["core"]["pipeline_revision"], 2)
        for item in (info["core"], info["wrapper"]):
            self.assertRegex(item["source_sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(item["rustc"].startswith("rustc "))
            self.assertIn("features", item)
            self.assertIn("build_profile", item)
        self.assertNotIn("pipeline_revision", self.call())
        self.assertNotIn("core", self.call())

    def test_incomplete_result_has_no_admission(self):
        result = self.call()
        self.assertEqual(result["status"], "incomplete_input")
        self.assertEqual(result["scope"], "evidence_only")
        self.assertNotIn("application_admitted", result)
        self.assertNotIn("origin", result)
        self.assertFalse(result["bindings"]["challenge_matches"])

    def test_explicit_context_and_bounded_input(self):
        for nonce in (b"", bytes(31), bytes(33)):
            with self.assertRaises(ValueError):
                self.call(nonce=nonce)
        for at in (-1, 253402300800):
            with self.assertRaises(ValueError):
                self.call(at=at)
        with self.assertRaises(ValueError):
            self.call(report=b" " * (4 * 1024 * 1024 + 1))

    def test_result_schema_rejects_admission_claim(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("Install jsonschema for schema checks")
        schema = json.loads(
            (
                Path(__file__).resolve().parents[2]
                / "schemas/verification-result-v2.json"
            ).read_bytes()
        )
        result = self.call()
        jsonschema.validate(result, schema)
        for key in ("application_admitted", "origin", "fresh_quote", "https_peer"):
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(dict(result, **{key: True}), schema)

    def test_inspection_never_accepts_malformed_report(self):
        for raw in (b"", b"{}", b"null", b"[]"):
            with self.assertRaises(ValueError):
                verifier.inspect_requirements(raw)

    def test_entry_comparison_schema_and_embedded_archive_stay_consistent(self):
        import jsonschema

        root = Path(__file__).resolve().parents[2] / "schemas"
        schema = json.loads((root / "verification-result-v2.json").read_bytes())
        archive = json.loads((root / "verification-archive-v2.json").read_bytes())
        embedded = archive["properties"]["verification"]
        for key in ("properties", "required", "additionalProperties", "$comment"):
            self.assertEqual(schema[key], embedded[key])
        result = self.call()
        self.assertTrue(all("ima_matches" not in check for check in result["checks"]))
        comparison = {
            "stage": "ima_reference", "status": "failed",
            "reason": "measurement_mismatch", "detail": "synthetic comparison",
            "ima_matches": [True, False],
        }
        result["checks"] = [comparison]
        jsonschema.validate(result, schema)
        for change in ({"stage": "snp_signature"}, {"ima_matches": [1]},
                       {"ima_matches": None}, {"ima_matches": [True] * 16385}):
            with self.subTest(change=list(change)), self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(dict(result, checks=[dict(comparison, **change)]), schema)

    def test_policy_product_is_explicit_and_bounded(self):
        policy = json.loads(POLICY)
        for product in ("Milan", "Genoa"):
            policy["platform"]["product"] = product
            result = verifier.verify(
                b"", b"", b"", b"", json.dumps(policy).encode(), bytes(32), 1750000000
            )
            self.assertEqual(result["status"], "incomplete_input")
        policy["platform"]["product"] = "Turin"
        with self.assertRaises(ValueError):
            verifier.verify(
                b"", b"", b"", b"", json.dumps(policy).encode(), bytes(32), 1750000000
            )

    def test_canonical_request_preserves_signed_fixture_and_exact_hashes(self):
        envelope = json.loads(SIGNED)
        inputs = [base64.b64decode(envelope["inputs"][key])
                  for key in ("report", "amd_chain", "vcek", "reference")]
        policy = base64.b64decode(envelope["policy"])
        nonce = base64.b64decode(envelope["context"]["expected_nonce_base64"])
        at = envelope["context"]["evaluation_unix_seconds"]
        expected = verifier.verify(*inputs, policy, nonce, at)
        self.assertEqual(expected["status"], "verified")
        self.assertEqual(verifier.verify_request_json(SIGNED), expected)
        self.assertEqual(expected["report_sha256"], hashlib.sha256(inputs[0]).hexdigest())
        self.assertEqual(expected["policy_sha256"], hashlib.sha256(policy).hexdigest())
        envelope["context"]["expected_nonce_base64"] = base64.b64encode(bytes(32)).decode()
        rejected = verifier.verify_request_json(json.dumps(envelope).encode())
        self.assertEqual(rejected["status"], "invalid_evidence")
        self.assertEqual(rejected["reason"], "quote_binding_invalid")

    def test_invocation_error_kinds_preserve_value_error_compatibility(self):
        cases = []
        for key, value, kind in (
            ("schema_version", 99, "unsupported_version"),
            ("schema_version", 2**100, "unsupported_version"),
            ("context", None, "invalid_context"),
            ("policy", "%%%%", "invalid_input"),
            ("policy", base64.b64encode(b"PRIVATE_BAD_POLICY").decode(), "invalid_policy"),
        ):
            envelope = json.loads(SIGNED)
            envelope[key] = value
            cases.append((json.dumps(envelope).encode(), kind))
        for key, value, kind in (
            ("profile", "unsupported/99", "unsupported_profile"),
            ("schema_version", 99, "unsupported_version"),
            ("schema_version", 2**100, "unsupported_version"),
        ):
            envelope = json.loads(SIGNED)
            policy = json.loads(base64.b64decode(envelope["policy"]))
            policy[key] = value
            envelope["policy"] = base64.b64encode(json.dumps(policy).encode()).decode()
            cases.append((json.dumps(envelope).encode(), kind))
        cases.extend([(b"PRIVATE_BAD_INPUT", "invalid_input"),
                      (b" " * (16 * 1024 * 1024 + 1), "resource_limit")])
        for request, kind in cases:
            with self.subTest(kind=kind), self.assertRaises(verifier.VerificationError) as error:
                verifier.verify_request_json(request)
            self.assertIsInstance(error.exception, ValueError)
            self.assertEqual(error.exception.kind, kind)
            self.assertNotIn("PRIVATE_", str(error.exception) + repr(error.exception))
        for nonce, at, kind in ((bytes(31), 0, "invalid_context"),
                                (bytes(32), -1, "invalid_context")):
            with self.assertRaises(verifier.VerificationError) as error:
                self.call(nonce=nonce, at=at)
            self.assertEqual(error.exception.kind, kind)
        self.assertTrue(issubclass(verifier.VerificationInternalError, RuntimeError))
        # Python integer conversion remains a representation check at the binding.
        for at, error_type in ((1.5, TypeError), (2**100, OverflowError)):
            with self.assertRaises(error_type):
                self.call(at=at)

    def test_support_metadata_describes_the_verified_backend(self):
        support = verifier.supported_profiles()
        self.assertEqual(support, {
            "profiles": [{"profile": "azure-snp-vtpm-ima/1", "wire_versions": [1]}],
            "input_schema_versions": [2], "policy_schema_versions": [2], "scope": "evidence_only",
        })
        result = verifier.verify_request_json(SIGNED)
        self.assertEqual(result["scope"], support["scope"])
        self.assertEqual(result["profile"], support["profiles"][0]["profile"])
        self.assertIn(result["wire_version"], support["profiles"][0]["wire_versions"])


if __name__ == "__main__":
    unittest.main()
