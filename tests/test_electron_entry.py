import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/pq-transition/scripts"))
from pqtransition.inventory import scan


class SourceEntryCoverage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def put(self, name, text="export {};"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def package(self, where, main):
        self.put(where, json.dumps({"devDependencies": {"electron": "latest"}, "main": main}))

    def test_selects_exact_build_entry_only(self):
        self.package("package.json", "./dist/app/build/start.js")
        self.put("dist/app/build/start.js", 'window.crypto.subtle.sign("RSA-PSS", key, data)')
        self.put("dist/app/build/other.js", 'window.crypto.subtle.sign("RSA-PSS", key, data)')
        self.put("dist/unrelated/bad.py", "def (")
        self.put("src/renderer.ts")
        result = scan(self.root)
        self.assertTrue(result["coverage"]["complete"], result["coverage"])
        self.assertEqual(result["coverage"]["scanned"], 3)
        self.assertEqual([(h["path"], h["process"]) for h in result["findings"]],
                         [("dist/app/build/start.js", "main")])

    def test_one_missing_main_in_monorepo(self):
        self.package("apps/one/package.json", "build/desktop.js")
        self.package("apps/two/package.json", "dist/desktop.js")
        self.put("apps/one/src/main.ts")
        self.put("apps/two/dist/desktop.js")
        result = scan(self.root)
        self.assertFalse(result["coverage"]["complete"])
        self.assertEqual([x["path"] for x in result["coverage"]["issues"]], ["apps/one/package.json"])
        self.assertEqual(result["coverage"]["issues"][0]["entry"], "build/desktop.js")
        self.assertEqual(result["electron"]["process_files"], {"main": 2})

    def test_extensionless_entry_resolution_skips_generated_siblings(self):
        self.package("package.json", "dist/run")
        for path in ("dist/run", "dist/run.js"):
            self.put(path, 'window.crypto.subtle.sign("RSA-PSS", key, data)')
        result = scan(self.root)
        self.assertTrue(result["coverage"]["complete"])
        self.assertEqual([(h["path"], h["process"]) for h in result["findings"]], [("dist/run", "main")])
        (self.root / "dist/run").unlink()
        self.put("dist/run/index.js", 'window.crypto.subtle.sign("RSA-PSS", key, data)')
        result = scan(self.root)
        self.assertEqual([h["path"] for h in result["findings"]], ["dist/run.js"])

    def test_blocked_dependency_or_symlink_entry(self):
        root = self.root
        for seq, main in enumerate(("dist/external/main.js", "dist/node_modules/x/start.js", "vendor/print.js")):
            prefix = "apps/p" + str(seq)
            self.package(prefix + "/package.json", main)
            if seq == 0:
                external = tempfile.TemporaryDirectory()
                self.addCleanup(external.cleanup)
                outside = Path(external.name) / "main.js"
                outside.write_text('window.crypto.subtle.sign("RSA-PSS", key, data)')
                link = root / prefix / "dist/external"
                link.parent.mkdir(parents=True)
                link.symlink_to(outside.parent, target_is_directory=True)
            else:
                self.put(prefix + "/" + main, 'window.crypto.subtle.sign("RSA-PSS", key, data)')
        result = scan(root)
        self.assertFalse(result["coverage"]["complete"])
        self.assertEqual(len(result["coverage"]["issues"]), 3)
        self.assertEqual(result["findings"], [])

    def test_invalid_packaged_main_despite_index(self):
        folder = "Example.app/Contents/Resources/app/"
        self.package(folder + "package.json", "../elsewhere.js")
        self.put(folder + "index.js")
        report = scan(self.root / "Example.app")
        self.assertEqual(report["scope"]["target"], "electron-app")
        self.assertFalse(report["coverage"]["complete"])
        self.assertEqual(report["coverage"]["issues"][0]["path"], "Contents/Resources/app/package.json")

    def test_exact_symlink_keeps_gap_with_js_fallback(self):
        self.package("package.json", "dist/run")
        self.put("dist/run.js", "export {};")
        external = tempfile.TemporaryDirectory()
        self.addCleanup(external.cleanup)
        outside = Path(external.name) / "external.js"
        outside.write_text('window.crypto.subtle.sign("RSA-PSS", key, data)')
        link = self.root / "dist/run"
        for target in (outside, outside.parent):
            with self.subTest(target=target.name):
                link.symlink_to(target, target_is_directory=target.is_dir())
                report = scan(self.root)
                self.assertFalse(report["coverage"]["complete"])
                self.assertIn("dist/run", [i["path"] for i in report["coverage"]["issues"]])
                self.assertFalse(report["findings"])
                link.unlink()

    def test_ordinary_resources_subdirectory_is_not_electron(self):
        self.put("Simple.app/Contents/Resources/app/settings.py", "value = 1")
        result = scan(self.root / "Simple.app")
        self.assertEqual(result["scope"]["target"], "macos-app")
        self.assertNotIn("electron", result)
