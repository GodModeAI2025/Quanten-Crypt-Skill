import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

CLI = Path(__file__).resolve().parents[1] / 'skills/pq-transition/scripts/pq.py'


def pack(files):
    tree = {'files': {}}
    payload = bytearray()
    for path, data in files.items():
        parts = path.split('/')
        current = tree
        for part in parts[:-1]:
            current = current['files'].setdefault(part, {'files': {}})
        current['files'][parts[-1]] = {'offset': str(len(payload)), 'size': len(data)}
        payload.extend(data)
    encoded = json.dumps(tree, separators=(',', ':')).encode()
    body = struct.pack('<I', len(encoded)) + encoded
    body += bytes(-len(body) % 4)
    header = struct.pack('<I', len(body)) + body
    return struct.pack('<II', 4, len(header)) + header + payload


class ElectronInventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = self.root / 'Archiv.app'
        self.resources = self.app / 'Contents/Resources'
        self.resources.mkdir(parents=True)
        self.files = {
            'package.json': b'{"main":"dist/desktop.js"}',
            'dist/desktop.js': b'const { BrowserWindow } = require("electron");\nnew BrowserWindow({webPreferences: {contextIsolation: false}});',
            'renderer/reader.ts': b'const key = await crypto.subtle.generateKey({name:"ECDH", namedCurve:"P-256"},false,["deriveKey"]);',
        }

    def scan(self, path, *options, status=0):
        proc = subprocess.run([sys.executable, CLI, 'scan', path, '--format', 'json', *options],
                              capture_output=True, timeout=15, text=True)
        self.assertEqual(proc.returncode, status, proc.stderr + proc.stdout)
        return json.loads(proc.stdout)

    def test_packed_app_and_archive_scan_actual_distribution(self):
        path = self.resources / 'app.asar'
        path.write_bytes(pack(self.files))
        for target in (self.app, path):
            with self.subTest(target=target):
                report = self.scan(target)
                self.assertEqual(report['coverage']['scanned'], 3)
                roles = {hit.get('process') for hit in report['findings']}
                self.assertIn('main', roles)
                self.assertIn('renderer', roles)
                self.assertTrue(any(hit['path'].endswith('app.asar!/dist/desktop.js') for hit in report['findings']))

    def test_unarchived_distribution_scans_dist_and_keeps_paths(self):
        for name, data in self.files.items():
            dest = self.resources / 'app' / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        report = self.scan(self.app)
        self.assertTrue(any(h['path'].startswith('Contents/Resources/app/dist/') for h in report['findings']))

    def test_nested_manifest_boundaries_in_monorepo(self):
        for pkg in ('desktop', 'web'):
            directory = self.root / pkg
            directory.mkdir()
            (directory / 'package.json').write_text('{"devDependencies":{"electron":"^40"}}' if pkg == 'desktop' else '{}')
            if pkg == "desktop":
                (directory / "index.js").write_text("module.exports = {};\n")
            (directory / 'renderer.ts').write_bytes(self.files['renderer/reader.ts'])
        report = self.scan(self.root)
        self.assertTrue(any(h.get('process') == 'renderer' and h['path'].startswith('desktop/') for h in report['findings']))
        self.assertFalse(any(h.get('process') and h['path'].startswith('web/') for h in report['findings']))

    def test_broken_archive_or_external_resource_directory_is_inconclusive(self):
        path = self.resources / 'app.asar'
        path.write_bytes(b'wrong format')
        report = self.scan(self.app, status=2)
        self.assertFalse(report['coverage']['complete'])
        path.unlink()
        (self.resources / 'app').symlink_to(self.root, target_is_directory=True)
        self.assertFalse(self.scan(self.app, status=2)['coverage']['complete'])

    def test_missing_archive_entry_and_native_code_are_visible(self):
        path = self.root / 'app.asar'
        path.write_bytes(pack({'package.json': b'{"main":"missing.js"}', 'addon.node': b'test'}))
        report = self.scan(path, status=2)
        self.assertFalse(report['coverage']['complete'])
        self.assertEqual(report['coverage']['skipped']['native'], 1)
