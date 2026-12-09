import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pqtls


class ConfigSecurityTests(unittest.TestCase):
    def render(self, **overrides):
        args = dict(server_name="example.test", listen="127.0.0.1:8443",
                    cert="/certs/cert.pem", key="/certs/key.pem",
                    backend="http://127.0.0.1:8080")
        args.update(overrides)
        return pqtls.render_gateway(**args)

    def test_blocks_config_injection(self):
        for name in ("test;include /tmp/x", "test\n}", "$host", "*.example.test", "-bad.test"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.render(server_name=name)
        for path in ("/x;include /tmp/a", "/certs/$host.key", '/x"; #', "relative.pem", "/x\n.pem"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.render(key=path)

    def test_blocks_backend_credentials_paths_and_injection(self):
        for backend in ("https://u:p@example.test:443", "https://example.test:443/path",
                        "https://example.test:443?a=1", "https://a;include:443",
                        "http://127.0.0.1:8080#bad", "file:///tmp/x"):
            with self.subTest(backend=backend), self.assertRaises(ValueError):
                self.render(backend=backend, backend_name="example.test", backend_ca="/ca.pem")

    def test_remote_plaintext_is_rejected(self):
        for backend in ("http://10.0.0.1:8080", "http://origin:8080", "http://localhost:8080",
                        "http://[::ffff:127.0.0.1]:8080", "http://2130706433:8080"):
            with self.subTest(backend=backend), self.assertRaises(ValueError):
                self.render(backend=backend)

    def test_ipv6_loopback_is_accepted(self):
        text = self.render(listen="[::1]:8443", backend="http://[::1]:8080")
        self.assertIn("proxy_pass http://[::1]:8080;", text)

    def test_backend_requires_explicit_authentication(self):
        for options in ({}, {"backend_name": "origin.test"}, {"backend_ca": "/ca.pem"}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.render(backend="https://origin.test:443", **options)

    def test_strict_profile_has_no_classical_fallback(self):
        text = self.render(profile="strict")
        self.assertIn("ssl_protocols TLSv1.3;", text)
        self.assertIn("ssl_ecdh_curve X25519MLKEM768;", text)
        self.assertNotIn("TLSv1.2", text)
        self.assertIn("ssl_session_tickets off;", text)
        self.assertIn("ssl_session_cache off;", text)

    def test_backend_strict_is_independent_of_frontend_compatibility(self):
        text = self.render(backend="https://origin.test:443", backend_name="origin.test",
                           backend_ca="/ca.pem", profile="compat")
        self.assertIn("proxy_ssl_verify on;", text)
        self.assertIn("proxy_ssl_protocols TLSv1.3;", text)
        self.assertIn("proxy_ssl_conf_command Groups X25519MLKEM768;", text)


class ProbeEvidenceTests(unittest.TestCase):
    def parse(self, stdout, stderr="", code=0):
        return pqtls.parse_handshake(subprocess.CompletedProcess([], code, stdout, stderr))

    def test_does_not_confuse_advertised_group_with_negotiated_group(self):
        result = self.parse("", "Supported groups: X25519MLKEM768\nProtocol: TLSv1.3\nVerification: OK\n")
        self.assertIsNone(result["group"])

    def test_failed_certificate_overrides_verification_text(self):
        result = self.parse("", "Protocol: TLSv1.3\nVerification: OK\n"
                            "Negotiated TLS1.3 group: X25519MLKEM768\ncertificate verify failed", code=1)
        self.assertFalse(result["certificate_verified"])
        self.assertFalse(result["connected"])

    def test_reads_openssl_brief_diagnostics_separately_from_http(self):
        result = self.parse("HTTP/1.1 200 OK\r\n\r\n", "Protocol version: TLSv1.3\n"
                            "Ciphersuite: TLS_AES_256_GCM_SHA384\n"
                            "Negotiated TLS1.3 group: X25519MLKEM768\n"
                            "Verification: OK\n")
        self.assertTrue(result["certificate_verified"])
        self.assertEqual(result["group"], pqtls.PQ_GROUP)
        self.assertEqual(result["protocol"], "TLSv1.3")
        self.assertEqual(result["http_status"], 200)

    def test_http_response_cannot_forge_tls_evidence(self):
        forged = "HTTP/1.1 200 OK\r\n\r\nProtocol version: TLSv1.3\n" \
                 "Negotiated TLS1.3 group: X25519MLKEM768\nVerification: OK\n"
        result = self.parse(forged, "Protocol version: TLSv1.2\nPeer Temp Key: X25519, 253 bits\nVerification: OK\n")
        self.assertEqual(result["protocol"], "TLSv1.2")
        self.assertEqual(result["group"], "X25519")
        result = self.parse(forged)
        self.assertFalse(result["certificate_verified"])
        self.assertIsNone(result["protocol"])

    def test_endpoint_injection_and_invalid_ports(self):
        for value in ("-connect:443", "example.test:0", "example.test:70000",
                      "user@example.test:443", "example.test:443/path", "x\n:443"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                pqtls.endpoint(value)

    def test_scoped_ipv6_addresses_are_rejected(self):
        for value in ("[fe80::1%eth0]:443", "[::1%zone;]:443", "[fe80::1%25eth0]:443"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                pqtls.endpoint(value)

    def test_certificate_subject_cannot_supply_diagnostic_fields(self):
        result = self.parse("", "Peer certificate: CN=Protocol version: TLSv1.3, "
                            "OU=Negotiated TLS1.3 group: X25519MLKEM768, "
                            "O=Verification: OK\nProtocol version: TLSv1.2\n"
                            "Peer Temp Key: X25519, 253 bits\n")
        self.assertEqual(result["protocol"], "TLSv1.2")
        self.assertEqual(result["group"], "X25519")
        self.assertFalse(result["certificate_verified"])


if __name__ == "__main__":
    unittest.main()
