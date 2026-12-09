import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = Path(__file__).resolve().parents[1] / 'skills/pq-transition/scripts/pq.py'
PIN = 'ssl_ecdh_curve X25519:prime256v1;\n'


class InventoryCLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'service'
        self.root.mkdir()
        self.baseline = self.root.parent / 'before.json'

    def invoke(self, *args):
        return subprocess.run([sys.executable, str(CLI), 'scan', str(self.root),
                               *map(str, args)], capture_output=True, text=True,
                              timeout=15)

    def report(self, *args, status=0):
        result = self.invoke('--format', 'json', *args)
        self.assertEqual(result.returncode, status, result.stderr + result.stdout)
        return json.loads(result.stdout)

    def test_inventory_privacy_sorting_and_filter(self):
        (self.root / 'b.conf').write_text(PIN)
        (self.root / 'a.conf').write_text(PIN + '# private-abc-X\n')
        (self.root / '.env').write_text('private-abc-X')
        (self.root / 'cert.key').write_text('private-abc-X')
        report = self.report('--fail-on', 'medium', status=1)
        self.assertEqual([x['path'] for x in report['findings']],
                         ['a.conf', 'b.conf', 'cert.key'])
        self.assertIsNone(report['findings'][-1]['line'])
        self.assertEqual(report['coverage']['scanned'], 2)
        self.assertEqual(report['coverage']['metadata_only'], 1)
        self.assertNotIn('private-abc-X', json.dumps(report))
        self.assertEqual(self.invoke().stdout, self.invoke().stdout)

    def test_baseline_matches_shifted_lines_counts_repeats_and_reports_removals(self):
        config = self.root / 'nginx.conf'
        config.write_text(PIN)
        self.baseline.write_text(json.dumps(self.report()))
        config.write_text('\n' + PIN + PIN)
        args = ('--baseline', self.baseline, '--fail-on', 'medium')
        after = self.report(*args, status=1)
        self.assertEqual([(x['line'], x['status']) for x in after['findings']],
                         [(2, 'existing'), (3, 'new')])
        config.write_text('# use runtime defaults\n')
        after = self.report(*args)
        self.assertEqual([x['line'] for x in after['absent']], [1])

    def test_js_gate_requires_crypto_binding_and_keeps_real_key_generation(self):
        source = self.root / 'entry.ts'
        decoy = ('const designTool = {publicEncrypt(text: string) { return text; }};\n'
                 'designTool.publicEncrypt("sample");\n')
        for desktop in (False, True):
            with self.subTest(electron=desktop):
                if desktop:
                    (self.root / 'package.json').write_text('{"main":"entry.ts","devDependencies":{"electron":"42"}}')
                source.write_text(decoy)
                self.assertEqual(self.report('--fail-on', 'high')['findings'], [])
                source.write_text(decoy + "import {generateKeyPairSync as make} from 'node:crypto';\n"
                                  "require('crypto').publicEncrypt(key, data);\n"
                                  "make('rsa');\nmake('ed25519');\nmake('x25519');\nmake('ml-dsa-65');")
                prefix = "electron-" if desktop else ""
                expected = [(prefix + "rsa-transport", 4), ("classical-key", 5),
                            (prefix + "classical-signature", 6), (prefix + "classical-kex", 7), ("pq-observed", 8)]
                report = self.report('--fail-on', 'high', status=1)
                self.assertEqual([(h['rule'], h['line']) for h in report['findings']], expected)

    def test_baseline_cannot_suppress_another_files_findings(self):
        (self.root / 'a.conf').write_text(PIN)
        self.baseline.write_text(json.dumps(self.report()))
        (self.root / 'b.conf').write_text(PIN)
        delta = self.report('--baseline', self.baseline, '--fail-on', 'medium', status=1)
        self.assertEqual(delta['findings'][1]['status'], 'new')

    def test_rejects_bad_schema_and_scope_mismatch(self):
        (self.root / 'a.py').write_text('answer = 42\n')
        self.baseline.write_text('{"findings": []}')
        self.assertEqual(self.invoke('--baseline', self.baseline).returncode, 2)
        self.baseline.write_text(json.dumps(self.report()))
        self.assertEqual(self.invoke('--include-tests', '--baseline', self.baseline).returncode, 2)

    def test_incomplete_coverage_overrides_gate_and_refuses_absence_claims(self):
        (self.root / 'a.conf').write_text(PIN)
        self.baseline.write_text(json.dumps(self.report()))
        (self.root / 'a.conf').write_bytes(b'\xff\xfe\x80')
        (self.root / 'b.conf').write_text(PIN)
        partial = self.report('--baseline', self.baseline, '--fail-on', 'medium', status=2)
        self.assertFalse(partial['coverage']['complete'])
        self.assertEqual(partial['coverage']['issues'][0]['path'], 'a.conf')
        self.assertEqual(partial['absent'], [])
        self.baseline.write_text(json.dumps(partial))
        self.assertEqual(self.invoke('--baseline', self.baseline).returncode, 2)

    def test_universal_newlines_preserve_line_and_fingerprint(self):
        path = self.root / 'nginx.conf'
        path.write_bytes(('# settings\n' + PIN).encode())
        self.baseline.write_text(json.dumps(self.report()))
        for newline in ('\r', '\r\n'):
            with self.subTest(newline=newline):
                path.write_bytes(('# settings' + newline + PIN.rstrip() + newline).encode())
                hit = self.report('--baseline', self.baseline)['findings'][0]
                self.assertEqual((hit['line'], hit['status']), (2, 'existing'))

    def test_directory_scope(self):
        (self.root / 'app.py').write_text('answer = 42')
        for directory in ('tests', 'node_modules'):
            (self.root / directory).mkdir()
            (self.root / directory / 'proxy.conf').write_text(PIN)
        self.assertEqual(self.report()['findings'], [])
        self.assertEqual(len(self.report('--include-tests')['findings']), 1)

    def test_symlinks_and_pipes(self):
        (self.root / 'app.py').write_text('pass')
        elsewhere = self.root.parent / 'outside'
        elsewhere.mkdir()
        (elsewhere / 'only.conf').write_text(PIN)
        (self.root / 'external').symlink_to(elsewhere, target_is_directory=True)
        (self.root / 'link.conf').symlink_to(elsewhere / 'only.conf')
        if hasattr(os, 'mkfifo'):
            os.mkfifo(self.root / 'pipe.conf')
        self.assertEqual(self.report()['findings'], [])

    def test_individual_source_file_and_coverage_by_language(self):
        path = self.root / "Signer.java"
        path.write_text('class Signer { void verify() { Signature.getInstance("SHA256withRSA"); } }')
        result = subprocess.run([sys.executable, CLI, "scan", path, "--format", "json"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["coverage"]["languages"], {"Java": 1})
        self.assertEqual(report["findings"][0]["rule"], "classical-signature")

    def test_polyglot_project_coverage_and_real_call_sites(self):
        samples = {
            "export.php": '<?php openssl_public_encrypt($data, $wrapped, $pub, OPENSSL_PKCS1_OAEP_PADDING);',
            "consumer.ts": 'globalThis.crypto.subtle.sign({name:"ECDSA", hash:"SHA-256"}, key, bytes);',
            "Import.java": 'class Import { void read() { Cipher.getInstance(\n"RSA/ECB/OAEPPadding"); } }',
            "archive.rb": "rsa = OpenSSL::PKey::RSA.new(pem)\nrsa.public_encrypt(data)",
        }
        for name, body in samples.items():
            (self.root / name).write_text(body)
        report = self.report('--fail-on', 'high', status=1)
        self.assertEqual(report["coverage"]["languages"], {"PHP": 1, "TypeScript": 1, "Java": 1, "Ruby": 1})
        expected = {"export.php": "rsa-transport", "consumer.ts": "classical-signature",
                    "Import.java": "rsa-transport", "archive.rb": "rsa-transport"}
        self.assertEqual({hit["path"]: hit["rule"] for hit in report["findings"]}, expected)
        self.assertNotIn("electron", report)

    def test_empty_or_missing_input_is_inconclusive(self):
        self.assertFalse(self.report(status=2)['coverage']['complete'])
        self.root.rmdir()
        self.assertEqual(self.invoke().returncode, 2)

    def test_untrusted_electron_entry_in_markdown(self):
        manifest = {"main": "<unsafe>.js", "dependencies": {"electron": "38"}}
        (self.root / "package.json").write_text(json.dumps(manifest))
        result = self.invoke()
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("<unsafe>", result.stdout)
        self.assertIn("unsafe", result.stdout)

    def test_untrusted_path_in_markdown(self):
        (self.root / '<x>|bad\nname.conf').write_text(PIN)
        report = self.invoke().stdout
        self.assertNotIn('<x>', report)
        self.assertNotIn('bad\nname', report)
        self.assertNotIn('|bad', report)
