import contextlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "openssl-service"
CLI = ROOT / "skills" / "pq-transition" / "scripts" / "pq.py"
sys.path.insert(0, str(CLI.parent))
from pqtransition.tls import find_openssl


def cli(*args, env=None):
    result = subprocess.run(
        [sys.executable, str(CLI), *args, "--format", "json"],
        capture_output=True, text=True, timeout=15, env=env,
    )
    if not result.stdout:
        raise AssertionError(result.stderr)
    return result.returncode, json.loads(result.stdout)


@contextlib.contextmanager
def service(stage, directory, env):
    """Wait for OpenSSL to publish its OS-assigned loopback port."""
    config = EXAMPLE / stage / "tls.cnf"
    log_path = directory / (stage + ".log")
    command = [
        env["PQ_OPENSSL"], "s_server", "-accept", "127.0.0.1:0", "-www",
        "-ssl_config", "archive_api", "-cert", str(directory / "server.pem"),
        "-key", str(directory / "server.key"),
    ]
    with log_path.open("wb") as log, subprocess.Popen(
        command, env=dict(env, OPENSSL_CONF=str(config)), stdin=subprocess.DEVNULL,
        stdout=log, stderr=subprocess.STDOUT,
    ) as server:
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                status = log_path.read_text(encoding="utf-8", errors="replace")
                match = re.search(r"^ACCEPT 127\.0\.0\.1:(\d+)\s*$", status, re.MULTILINE)
                if match:
                    yield match.group(1)
                    return
                if server.poll() is not None:
                    if "BIO_bind:Operation not permitted" in status or "BIO_bind:Permission denied" in status:
                        raise unittest.SkipTest("Lokale TCP-Listener sind in dieser Umgebung gesperrt.")
                    raise AssertionError("OpenSSL-Testserver konnte nicht starten.\n" + status)
                time.sleep(0.05)
            raise AssertionError("OpenSSL hat keinen lokalen Port gemeldet.\n" + status)
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    server.kill()


class MigrationExampleTests(unittest.TestCase):
    def test_inventory_baseline_follows_the_service_change(self):
        code, before = cli("scan", str(EXAMPLE / "before"), "--fail-on", "medium")
        self.assertEqual(code, 1, before)
        self.assertEqual([(h["path"], h["rule"]) for h in before["findings"]],
                         [("tls.cnf", "classical-groups")])
        with tempfile.TemporaryDirectory() as temporary:
            baseline = Path(temporary) / "baseline.json"
            baseline.write_text(json.dumps(before), encoding="utf-8")
            code, after = cli("scan", str(EXAMPLE / "after"), "--baseline", str(baseline),
                              "--fail-on", "medium")
        self.assertEqual(code, 0, after)
        self.assertEqual([(h["rule"], h["status"]) for h in after["findings"]],
                         [("pq-observed", "new")])
        self.assertEqual([h["rule"] for h in after["absent"]], ["classical-groups"])

    @unittest.skipUnless(os.environ.get("PQ_TRANSITION_TEST_TLS_LOCAL") == "1",
                         "Loopback-Test mit PQ_TRANSITION_TEST_TLS_LOCAL=1 einschalten")
    def test_effective_groups_before_and_after(self):
        try:
            executable, version = find_openssl()
        except ValueError as err:
            self.skipTest(str(err))
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            neutral_config = directory / "client.cnf"
            neutral_config.write_text("[req]\ndistinguished_name=subject\n[subject]\n", encoding="ascii")
            cert = directory / "server.pem"
            env = dict(os.environ, OPENSSL_CONF=str(neutral_config), LC_ALL="C", PQ_OPENSSL=executable)
            env.pop("SSLKEYLOGFILE", None)
            groups = subprocess.run([executable, "list", "-tls-groups"], env=env,
                                    capture_output=True, text=True, timeout=5)
            if groups.returncode or "X25519MLKEM768" not in groups.stdout:
                self.skipTest("Der OpenSSL-Client benötigt die TLS-Gruppe X25519MLKEM768 (ab 3.5).")
            subprocess.run(
                [executable, "req", "-new", "-x509", "-newkey", "ec",
                 "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1",
                 "-subj", "/CN=pq-transition-test", "-addext", "subjectAltName=IP:127.0.0.1",
                 "-keyout", str(directory / "server.key"), "-out", str(cert)],
                check=True, env=env, capture_output=True, timeout=10,
            )
            env["SSL_CERT_FILE"] = str(cert)
            scenarios = {
                "before": [("default", 1, "classical", "x25519")],
                "after": [("default", 0, "hybrid", "x25519mlkem768"),
                          ("hybrid", 0, "hybrid", "x25519mlkem768"),
                          ("classical", 0, "classical", "x25519")],
            }
            for stage, cases in scenarios.items():
                with service(stage, directory, env) as port:
                    for profile, expected_code, status, group in cases:
                        with self.subTest(stage=stage, profile=profile):
                            code, result = cli("tls", "127.0.0.1", "--port", port,
                                               "--profile", profile, env=env)
                            self.assertEqual(code, expected_code, result)
                            self.assertEqual(result["status"], status)
                            self.assertEqual(result["group"].lower(), group)
                            self.assertEqual(result["protocol"], "TLSv1.3")
                            self.assertEqual((result["openssl_path"], result["openssl_version"]),
                                             (executable, version))
                    if stage == "before":
                        code, result = cli("tls", "127.0.0.1", "--port", port, "--profile", "hybrid", env=env)
                        self.assertEqual((code, result["status"]), (2, "inconclusive"))
                    else:
                        # Same listener, same trusted chain, different identity than its IP SAN.
                        code, result = cli("tls", "localhost", "--port", port, env=env)
                        self.assertEqual((code, result["status"]), (2, "inconclusive"))
                        self.assertIn("Zertifikatsprüfung", result["message"])
