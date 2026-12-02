"""The v0.3 browser declares only approved verifier service origins."""
import json
import tempfile
import unittest
from pathlib import Path
from extension.build import approved_origins, write_browser_manifest

class BrowserServiceBoundary(unittest.TestCase):
    def test_service_origin_is_explicit_and_has_no_material_hosts(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);config=root/'origins.json'
            config.write_text(json.dumps({'origins':['https://verifier.example']}))
            origins=approved_origins(config)
            write_browser_manifest(root,'chromium',origins)
            manifest=json.loads((root/'manifest.json').read_text())
            self.assertEqual(manifest['optional_host_permissions'],['https://verifier.example/*'])
            self.assertNotIn('host_permissions',manifest)

    def test_default_package_requires_runtime_origin_permission(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            write_browser_manifest(root,'chromium',approved_origins(None))
            manifest=json.loads((root/'manifest.json').read_text())
            self.assertEqual(manifest['optional_host_permissions'],['https://*/*'])
            self.assertNotIn('host_permissions',manifest)

    def test_no_peer_selected_authority_or_credential_url(self):
        with tempfile.TemporaryDirectory() as directory:
            config=Path(directory)/'origins.json'
            for value in ['http://verifier.example','https://user:secret@verifier.example','https://verifier.example/path']:
                config.write_text(json.dumps({'origins':[value]}))
                with self.assertRaises(SystemExit):
                    approved_origins(config)
