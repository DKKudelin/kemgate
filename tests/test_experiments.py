import json
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from experiments import Proxy, browser_result, write_summary


class ExperimentSafetyTests(unittest.TestCase):
    def test_decodes_browser_evidence_but_not_echoed_javascript(self):
        expected = {"executed":True,"evidence_consistent":True,"cases":[]}
        encoded = json.dumps("PQTLS_RESULT=" + json.dumps(expected))
        self.assertEqual(browser_result({"result":encoded}),expected)
        self.assertIsNone(browser_result("return 'PQTLS_RESULT=' + JSON.stringify(result);"))

    def test_proxy_is_loopback_only_and_rejects_non_test_destinations(self):
        proxy = Proxy({})
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        try:
            self.assertEqual(proxy.server_address[0], "127.0.0.1")
            for request in (b"CONNECT example.com:443 HTTP/1.1\r\n\r\n",
                            b"GET http://example.com/ HTTP/1.1\r\n\r\n"):
                with socket.create_connection(proxy.server_address, timeout=2) as client:
                    client.sendall(request)
                    self.assertTrue(client.recv(1024).startswith(b"HTTP/1.1 403"))
        finally:
            proxy.stopping.set()
            proxy.shutdown()
            proxy.server_close()
            thread.join(2)

    def test_failed_browser_run_is_reported_as_unverified(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "browsers.json"
            write_summary({"kind":"browsers", "browsers":[{"browser":"example", "executed":False}]},output)
            summary=output.with_suffix(".md").read_text()
            self.assertIn("Не проверено",summary)
            self.assertIn("Не подтверждено",summary)


if __name__ == "__main__":
    unittest.main()
