import sys
import unittest
from pathlib import Path
from textwrap import dedent

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/pq-transition/scripts"))
from pqtransition import electron


class ElectronTests(unittest.TestCase):
    def inspect(self, source, path="src/entry.ts", package=None):
        return electron.inspect_source(path, dedent(source).strip(), package)

    def test_explicit_manifest_and_safe_main(self):
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            self.assertEqual(electron.manifest('{"main":"./out/main.cjs","' + section + '":{"electron":"^32"}}'),
                             {"main": "out/main.cjs"})
        self.assertIsNone(electron.manifest('{"description":"electron","scripts":{"electron":"electron ."}}'))
        self.assertIsNone(electron.manifest('{"build":{"dependencies":{"electron":"34"}}}'))
        self.assertEqual(electron.manifest('{"dependencies":{"electron":"1"},"main":"../../somewhere"}'), {"main": ""})
        self.assertEqual(electron.manifest('{"name":"packaged-test"}', packaged=True), {"main": "index.js"})
        self.assertEqual(electron.manifest('{"main":42}', packaged=True), {"main": ""})
        with self.assertRaises(SyntaxError):
            electron.manifest("[]", packaged=True)
        with self.assertRaises(SyntaxError):
            electron.manifest("{")

    def test_scope_and_processes(self):
        self.assertEqual(self.inspect("globalThis.crypto.subtle.sign('RSA-PSS', key, b)"), (None, []))
        self.assertEqual(self.inspect("import type {BrowserWindow} from 'electron'"), (None, []))
        self.assertEqual(self.inspect("import {type BrowserWindow} from 'electron'"), (None, []))
        self.assertEqual(self.inspect("obj.require('electron')"), (None, []))
        self.assertEqual(self.inspect('import "electron";'), ("unknown", []))
        self.assertEqual(self.inspect("const { ipcRenderer } = require('electron')"), ("unknown", []))
        self.assertEqual(self.inspect("import {contextBridge as bridge} from 'electron/renderer'"), ("preload", []))
        self.assertEqual(self.inspect("0", path="src/entry.ts", package={"main":"src/entry.ts"}), ("main", []))
        self.assertEqual(self.inspect("0", path="src/preload/index.ts", package={}), ("preload", []))
        self.assertEqual(self.inspect("0", path="src/renderer/App.tsx", package={}), ("renderer", []))

    def test_actual_constructor_and_literal_options(self):
        role, hits = self.inspect("""
          import {BrowserWindow as Window} from 'electron/main';
          const sample = { webPreferences: { nodeIntegration: true } };
          const win = new Window({
              webPreferences: {
                nodeIntegration: true,
                contextIsolation: false,
                sandbox: false,
                webSecurity: false,
                other: {sandbox: false},
              }
          });
          new OtherWindow({webPreferences: {nodeIntegration: true}});
        """)
        self.assertEqual(role, "main")
        self.assertEqual(hits, [("electron-node-integration", 5), ("electron-context-isolation", 6),
                                ("electron-sandbox", 7), ("electron-web-security", 8)])

    def test_options_overrides_and_secure_literals(self):
        _, hits = self.inspect("""
          const {BrowserWindow: Win} = require("electron");
          new Win({webPreferences: {contextIsolation: true, sandbox: true, nodeIntegration: false}});
          new Win({webPreferences: {sandbox: false, ...overrides}});
          new Win({webPreferences: {sandbox: false && flag}});
          new Win({webPreferences: {sandbox: false}, ...overrides});
          new Win({webPreferences: {...initialOptions, sandbox: false}});
        """)
        self.assertEqual(hits, [("electron-sandbox", 6)])

    def test_node_imports_and_aliases(self):
        role, hits = self.inspect("""
          import {publicEncrypt as wrap, createECDH} from 'node:crypto';
          const crypto = require('crypto');
          wrap(pub, data);
          createECDH('prime256v1');
          crypto.createSign('RSA-SHA256');
          myCrypto.publicEncrypt(pub, data);
          publicEncrypt(pub, data);
          something.wrap(pub, data);
        """, "src/main.ts", {})
        self.assertEqual(role, "main")
        self.assertEqual(hits, [("electron-rsa-transport", 3), ("electron-classical-kex", 4),
                                ("electron-classical-signature", 5)])

    def test_webcrypto_argument_roles_and_safe_operations(self):
        role, hits = self.inspect("""
          window.crypto.subtle.encrypt({name:"RSA-OAEP"}, pub, bytes);
          globalThis.crypto.subtle.wrapKey("raw", key, pub,
            {name: "RSA-OAEP"});
          crypto.subtle.sign({name:"ECDSA", hash:"SHA-256"}, key, bytes);
          self.crypto.subtle.deriveBits({name: "ECDH", public: peer}, key, 256);
          crypto.subtle.digest("SHA-256", data);
          crypto.subtle.encrypt({name:"AES-GCM"}, key, data);
          crypto.subtle.verify({name:"HMAC"}, key, sig, data);
          other.crypto.subtle.sign("RSA-PSS", key, data);
          crypto.subtle.wrapKey("RSA-OAEP", key, pub, "AES-KW");
          crypto.subtle.decrypt({name:"RSA-OAEP", ...overrides}, pub, bytes);
        """, "renderer/index.ts", {})
        self.assertEqual(role, "renderer")
        self.assertEqual(hits, [("electron-rsa-transport", 1), ("electron-rsa-transport", 2),
                                ("electron-classical-signature", 4), ("electron-classical-kex", 5)])

    def test_quoted_and_commented_examples(self):
        self.assertEqual(self.inspect("""
          const s = "import electron from 'electron'";
          // require('electron')
          /* new BrowserWindow({webPreferences:{sandbox:false}}) */
        """), (None, []))
        self.assertEqual(self.inspect("""
          import * as E from 'electron';
          const sample = "new E.BrowserWindow({webPreferences:{sandbox:false}})";
          const template = `crypto.subtle.encrypt("RSA-OAEP", key, bytes)`;
          const rx = /crypto.subtle.sign("RSA-PSS",key)/;
          new E.BrowserWindow({webPreferences: {sandbox: true}});
        """), ("main", []))

    def test_bundled_node_webcrypto_and_preload(self):
        self.assertEqual(self.inspect("""
          const {contextBridge} = require('electron');
          const {webcrypto: wc} = require('node:crypto');
          wc.subtle.verify("Ed25519", key, sig, payload);
        """), ("preload", [("electron-classical-signature", 3)]))

    def test_scoped_bindings_and_imported_decoys(self):
        source = """
          import {BrowserWindow} from "electron";
          import crypto from "./demo";
          function build(BrowserWindow) {
            return new BrowserWindow({webPreferences: {sandbox: false}});
          }
          new BrowserWindow({webPreferences: {sandbox: false}});
          crypto.subtle.deriveBits("X25519", key, 256);
          function fake() {
            const window = demo();
            return window.crypto.subtle.sign("Ed25519", key, data);
          }
          window.crypto.subtle.sign("Ed25519", key, data);
        """
        self.assertEqual(self.inspect(source), ("main", [("electron-sandbox", 6), ("electron-classical-signature", 12)]))
        self.assertEqual(electron.crypto_observations(dedent(source).strip()), [("classical-signature", 12)])

    def test_commonjs_member_capture(self):
        self.assertEqual(self.inspect("""
          const wrap = require('node:crypto').publicEncrypt;
          wrap(key, data);
          wrap.publicEncrypt(key, data);
        """, "src/main.ts", {}), ("main", [("electron-rsa-transport", 2)]))

    def test_rule_metadata(self):
        for name, entry in electron.RULES.items():
            self.assertTrue(name.startswith("electron-"))
            self.assertEqual(set(entry), {"title", "category", "severity", "action"})
            self.assertTrue(all(isinstance(v, str) and v for v in entry.values()))
