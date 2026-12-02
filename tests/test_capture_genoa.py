"""Bound capture separately from the retained caller appraisal window."""
import http.server
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"scripts"))
import capture_genoa


class CaptureBudget(unittest.TestCase):
    def capture(self, delay, budget):
        class Collector(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                time.sleep(delay)
                self.send_response(200)
                self.send_header("Content-Length", "4")
                self.end_headers()
                try:
                    self.wfile.write(b"wire")
                except BrokenPipeError:
                    pass

            def log_message(self, *args):
                pass

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Collector) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with tempfile.TemporaryDirectory() as directory:
                    target = Path(directory)/"capture"
                    argv = ["capture_genoa.py", str(target), "--port", str(server.server_port)]
                    with patch.object(sys, "argv", argv), patch.object(capture_genoa, "CAPTURE_SECONDS", budget):
                        if delay > budget:
                            with self.assertRaises((TimeoutError, SystemExit)):
                                capture_genoa.main()
                            self.assertFalse((target/"wire.json").exists())
                        else:
                            capture_genoa.main()
                            self.assertEqual((target/"wire.json").read_bytes(), b"wire")
                            self.assertEqual(len((target/"nonce").read_bytes()), 32)
            finally:
                server.shutdown()
                thread.join()

    def test_capture_within_budget_preserves_bytes(self):
        self.capture(0.01, 1)

    def test_expired_capture_is_not_retained(self):
        self.capture(0.15, 0.03)
