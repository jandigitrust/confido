"""The legacy Python console transport was retired with the evidence API."""
import unittest
import importlib.util
class RetiredConsole(unittest.TestCase):
    def test_no_implicit_legacy_console(self):
        self.assertIsNone(importlib.util.find_spec('confido_client.console'))
