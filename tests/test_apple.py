import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest

CLI = Path(__file__).resolve().parents[1] / "skills/pq-transition/scripts/pq.py"


class AppleInventory(unittest.TestCase):
    def run_scan(self, root, *args):
        process = subprocess.run([sys.executable, CLI, "scan", root, "--format", "json", *args],
                                 capture_output=True, text=True, timeout=10)
        return process.returncode, json.loads(process.stdout)

    def test_binary_and_xml_plists_have_stable_semantic_ids(self):
        ats = {"NSAllowsArbitraryLoads": True, "NSAllowsArbitraryLoadsInWebContent": False,
               "NSExceptionDomains": {"internal.test": {"NSExceptionMinimumTLSVersion": "TLSv1.0"}}}
        config = {"NSAppTransportSecurity": ats, "Token": "sensitive-test-value"}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "Release-Info.plist")
            path.write_bytes(plistlib.dumps(config))
            code, before = self.run_scan(temp, "--fail-on", "medium")
            self.assertEqual(code, 1)
            self.assertEqual([x["rule"] for x in before["findings"]], ["ats-domain-minimum"])
            self.assertIn("NSExceptionMinimumTLSVersion", before["findings"][0]["locator"])
            self.assertNotIn("sensitive-test-value", json.dumps(before))
            baseline = Path(temp, "baseline.json")
            baseline.write_text(json.dumps(before))
            path.write_bytes(plistlib.dumps(config, fmt=plistlib.FMT_BINARY))
            code, after = self.run_scan(temp, "--baseline", baseline, "--fail-on", "medium")
            self.assertEqual(code, 0)
            self.assertEqual(after["findings"][0]["status"], "existing")

    def test_global_and_per_domain_ats_are_separate(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "Info.plist")
            ats = {"NSAllowsArbitraryLoads": True, "NSExceptionDomains": {
                "api.test": {"NSExceptionAllowsInsecureHTTPLoads": False},
                "old.test": {"NSExceptionAllowsInsecureHTTPLoads": True}}}
            path.write_bytes(plistlib.dumps({"NSAppTransportSecurity": ats}))
            self.assertEqual({x["rule"] for x in self.run_scan(temp)[1]["findings"]},
                             {"ats-global", "ats-domain-http"})

    def test_invalid_plist_and_typeless_flag_leave_gap(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "Info.plist")
            for data in (b"bplist00not-a-plist", plistlib.dumps({
                    "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": "$(CONFIG_VALUE)"}})):
                with self.subTest(data=data):
                    path.write_bytes(data)
                    code, report = self.run_scan(temp)
                    self.assertEqual(code, 2)
                    self.assertIn("Info.plist", [issue["path"] for issue in report["coverage"]["issues"]])

    def test_xcode_test_targets_are_opt_in(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "App.swift").write_text("import Foundation\n")
            folder = Path(temp, "MyAppUITests")
            folder.mkdir()
            (folder / "HandshakeTests.swift").write_text("let key = P256.Signing.PrivateKey()\n")
            self.assertEqual(self.run_scan(temp)[1]["findings"], [])
            self.assertEqual(len(self.run_scan(temp, "--include-tests")[1]["findings"]), 1)

    def test_generated_xcode_plist_and_archives(self):
        with tempfile.TemporaryDirectory() as temp:
            xcodeproj = Path(temp, "App.xcodeproj")
            xcodeproj.mkdir()
            (xcodeproj / "project.pbxproj").write_text("GENERATE_INFOPLIST_FILE = YES;\n")
            ignored = Path(temp, "App.xcarchive")
            ignored.mkdir()
            (ignored / "Info.plist").write_bytes(b"bad")
            code, report = self.run_scan(temp)
            self.assertEqual(code, 0)
            self.assertEqual([x["rule"] for x in report["findings"]], ["xcode-generated-plist"])
