import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/pq-transition/scripts"))
from pqtransition import tls


def summary(group_line):
    return "\n".join((
        "CONNECTION ESTABLISHED",
        "Protocol version: TLSv1.3",
        "Ciphersuite: TLS_AES_256_GCM_SHA384",
        "Peer certificate: CN=example.test",
        "Verification: OK",
        group_line,
        "DONE",
    ))


class TlsTests(unittest.TestCase):
    def setUp(self):
        selection = patch.object(tls, "find_openssl", return_value=("/opt/example/openssl", "OpenSSL 3.6.2"))
        selection.start()
        self.addCleanup(selection.stop)

    def handshake(self, diagnostics, returncode=0):
        response = subprocess.CompletedProcess([], returncode, stderr=diagnostics.encode())
        with patch.object(tls.subprocess, "run", return_value=response):
            return tls.check("example.test")

    def test_only_observed_group_counts(self):
        for field in ("Negotiated TLS1.3 group", "Peer Temp Key"):
            with self.subTest(field=field):
                code, data = self.handshake(summary(field + ": X25519MLKEM768"))
                self.assertEqual((code, data["group"]), (0, "X25519MLKEM768"))
                self.assertEqual(data["openssl_path"], "/opt/example/openssl")
                self.assertEqual(data["openssl_version"], "OpenSSL 3.6.2")
        for value in ("X25519, 253 bits", "ECDH, prime256v1, 256 bits", "DH, 3072 bits"):
            with self.subTest(value=value):
                self.assertEqual(self.handshake(summary("Peer Temp Key: " + value))[0], 1)
        crlf = summary("Negotiated TLS1.3 group: SecP384r1MLKEM1024").replace("\n", "\r\n")
        self.assertEqual(self.handshake(crlf)[0], 0)

    def test_ambiguous_or_unverified_returns_inconclusive(self):
        handshake = summary("Negotiated TLS1.3 group: X25519MLKEM768")
        for text in (
            handshake.replace("Verification: OK", "Verification error: untrusted"),
            handshake.replace("Protocol version: TLSv1.3", "Protocol version: TLSv1.2"),
            handshake.replace("Peer certificate: CN=example.test", "No peer certificate or raw public key"),
            handshake + "\nPeer Temp Key: X25519, 253 bits",
            handshake + "\nVerification error: untrusted",
            handshake + "\nProtocol version: TLSv1.2",
            summary("Supported groups: X25519MLKEM768"),
            summary("Peer Temp Key: ECDH, X25519MLKEM768, 256 bits"),
            summary("Negotiated TLS1.3 group: MLKEM768"),
            summary("Negotiated TLS1.3 group: future_X25519MLKEM768"),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.handshake(text)[0], 2)
        code, result = self.handshake(handshake + "\nprivate diagnostics", 1)
        self.assertEqual(code, 2)
        self.assertNotIn("private diagnostics", str(result))

    @patch("pqtransition.tls.subprocess.run")
    def test_input_validation_precedes_execution(self, run):
        for host in ("", "valid.test:8443", "-help", "x/y", "localhost\n", "a..b",
                     "https://example.test", "x%eth0", "127.0.0.999", " name.test"):
            with self.subTest(host=host):
                self.assertEqual(tls.check(host)[0], 2)
        for port in (0, 65536, True, 4.5, "443"):
            with self.subTest(port=port):
                self.assertEqual(tls.check("example.test", port)[0], 2)
        run.assert_not_called()

    @patch("pqtransition.tls.subprocess.run")
    def test_certificate_identity_and_default_groups(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stderr=b"")
        for host, connect, identity in (
            ("example.test", "example.test:3443", "-verify_hostname"),
            ("127.0.0.1", "127.0.0.1:3443", "-verify_ip"),
            ("::1", "[::1]:3443", "-verify_ip"),
        ):
            with self.subTest(host=host), patch.dict(os.environ, {"SSLKEYLOGFILE": "ignored"}):
                tls.check(host, 3443)
                argv = run.call_args.args[0]
                self.assertEqual(argv[argv.index("-connect") + 1], connect)
                self.assertEqual(argv[argv.index(identity) + 1], host)
                self.assertIn("-verify_return_error", argv)
                self.assertEqual("-servername" in argv, identity == "-verify_hostname")
                self.assertNotIn("-groups", argv)
                self.assertNotIn("SSLKEYLOGFILE", run.call_args.kwargs["env"])
                self.assertIs(run.call_args.kwargs["stdout"], subprocess.DEVNULL)

    def test_local_tool_failures(self):
        for error in (FileNotFoundError(), subprocess.TimeoutExpired("openssl", 10)):
            with self.subTest(error=error), patch.object(tls.subprocess, "run", side_effect=error):
                self.assertEqual(tls.check("example.test")[0], 2)

    @patch("pqtransition.tls.subprocess.run")
    def test_explicit_profiles_and_impossible_results(self, run):
        self.assertEqual(tls.check("example.test", profile="any")[0], 2)
        run.assert_not_called()
        for profile, offer, observed, expected in (
            ("hybrid", "X25519MLKEM768", "X25519MLKEM768", 0),
            ("hybrid", "X25519MLKEM768", "X25519", 2),
            ("classical", "X25519:P-256", "X25519", 0),
            ("classical", "X25519:P-256", "X25519MLKEM768", 2),
        ):
            with self.subTest(profile=profile, observed=observed):
                diagnostics = summary("Negotiated TLS1.3 group: " + observed).encode()
                run.return_value = subprocess.CompletedProcess([], 0, stderr=diagnostics)
                code, result = tls.check("example.test", profile=profile)
                self.assertEqual((code, result["profile"]), (expected, profile))
                argv = run.call_args.args[0]
                self.assertEqual(argv[argv.index("-groups") + 1], offer)


class RuntimeDiscoveryTests(unittest.TestCase):
    def test_skip_libressl_and_older_openssl_in_path(self):
        with tempfile.TemporaryDirectory() as name:
            paths = [Path(name) / subdir / "openssl" for subdir in ("apple", "old", "new")]
            for path in paths:
                path.parent.mkdir()
                path.touch(mode=0o755)
            versions = iter((b"LibreSSL 3.9.0", b"OpenSSL 3.4.4 2026", b"OpenSSL 3.5.1 2026"))
            def version(*args, **kwargs):
                return subprocess.CompletedProcess(args, 0, stdout=next(versions))

            search = os.pathsep.join(str(path.parent) for path in paths)
            with patch.dict(os.environ, {"PATH": search}, clear=True), patch.object(tls.subprocess, "run", side_effect=version):
                self.assertEqual(tls.find_openssl(), (str(paths[-1].resolve()), "OpenSSL 3.5.1"))

    def test_apple_silicon_and_intel_keg_only_candidates(self):
        for arch, prefix in (("x86_64", "/usr/local"), ("arm64", "/opt/homebrew")):
            with self.subTest(arch=arch), patch.dict(os.environ, {"PATH": "/usr/bin"}, clear=True), \
                    patch.object(tls.sys, "platform", "darwin"), patch.object(tls.platform, "machine", return_value=arch):
                candidates = list(tls._candidate_paths())
                expected = prefix + "/opt/openssl@3/bin/openssl"
                other = "/usr/local" if prefix == "/opt/homebrew" else "/opt/homebrew"
                self.assertLess(candidates.index(expected), candidates.index(other + "/opt/openssl@3/bin/openssl"))
                self.assertIn("/usr/bin/openssl", candidates)

    def test_bad_explicit_override_never_falls_back_to_path(self):
        with patch.dict(os.environ, {"PQ_OPENSSL": "/does/not/exist/pq-openssl"}), \
                patch.object(tls.subprocess, "run") as run:
            code, result = tls.check("localhost")
            self.assertEqual(code, 2)
            self.assertIn("PQ_OPENSSL", result["message"])
            run.assert_not_called()
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "explicit OpenSSL"
            path.touch(mode=0o755)
            with patch.dict(os.environ, {"PQ_OPENSSL": str(path)}), patch.object(tls.subprocess, "run") as run:
                run.return_value = subprocess.CompletedProcess([], 0, stdout=b"LibreSSL 4.1.0")
                self.assertEqual(tls.check("localhost")[0], 2)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_args.args[0], [str(path.resolve()), "version"])
