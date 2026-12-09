import sys
import unittest
from pathlib import Path
from textwrap import dedent

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/pq-transition/scripts"))
from pqtransition.rules import RULES, detect, supports


class RulesTests(unittest.TestCase):
    def assert_hits(self, path, source, expected):
        self.assertEqual(list(detect(path, dedent(source).strip())), expected)

    def test_python_aliases_multiline_and_line_numbers(self):
        self.assert_hits("box.py", """
            from cryptography.hazmat.primitives.asymmetric import padding as p
            ciphertext = public.encrypt(
                key_bytes,
                p.OAEP(mgf=mgf, algorithm=digest, label=None),
            )
            signature = private.sign(message, p.PSS(mgf=mgf, salt_length=32), digest)
        """, [("rsa-transport", 2), ("classical-signature", 6)])

    def test_python_context(self):
        self.assert_hits("keys.py", """
            from cryptography.hazmat.primitives.asymmetric import x25519 as x
            from cryptography.hazmat.primitives.asymmetric import ed25519
            from hashlib import sha256
            key = x.X25519PrivateKey.generate()
            sign_key = ed25519.Ed25519PrivateKey.generate()
            h = sha256(b"payload")
            documentation = "x.X25519PrivateKey.generate()"
            # ed25519.Ed25519PrivateKey.generate()
        """, [("classical-kex", 4), ("classical-signature", 5)])

    def test_non_crypto_aliases(self):
        self.assert_hits("other.py", """
            from my_package import padding
            token = obj.encrypt(data, padding.OAEP())
        """, [])

    def test_scoped_python_aliases(self):
        self.assert_hits("box.py", """
            def encrypt(k):
                from Crypto.Cipher import PKCS1_OAEP as codec
                return codec.new(k)

            def configure(k):
                import unrelated as codec
                return codec.new(k)
        """, [("rsa-transport", 3)])
        self.assert_hits("shadow.py", """
            from Crypto.Cipher import PKCS1_OAEP as codec
            def format(k, codec):
                return codec.new(k)
            def open_box(k):
                return codec.new(k)
        """, [("rsa-transport", 5)])

    def test_python_symmetric_legacy_and_jwt(self):
        self.assert_hits("auth.py", '''
            import jwt
            from Crypto.Cipher import DES as des
            a = des.new(k)
            s = jwt.encode(payload, key, algorithm="ES256")
            h = jwt.encode(payload, key, algorithm="HS256")
        ''', [("legacy-cipher", 3), ("classical-signature", 4)])

    def test_language_specific_calls(self):
        for path, snippet, rule in [
            ("key.go", "return rsa.EncryptOAEP(h, random, pub, key, nil)", "rsa-transport"),
            ("sign.go", "sig := ed25519.Sign(private, data)", "classical-signature"),
            ("swap.go", "k, err := ecdh.X25519().GenerateKey(rand.Reader)", "classical-kex"),
            ("key.ts", "const key = require('node:crypto').publicEncrypt(opts, payload);", "rsa-transport"),
            ("s.mjs", "import crypto from 'node:crypto'; crypto.createSign('RSA-SHA256');", "classical-signature"),
            ("c.java", 'Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");', "rsa-transport"),
            ("k.java", 'KeyAgreement.getInstance("X25519");', "classical-kex"),
            ("s.cs", "var sig = rsa.SignData(bytes, hash, RSASignaturePadding.Pss);", "classical-signature"),
            ("s.swift", "let priv = Curve25519.KeyAgreement.PrivateKey()", "classical-kex"),
            ("x.c", "EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);", "rsa-transport"),
            ("x.rs", "let secret = x25519_dalek::StaticSecret::random();", "classical-kex"),
        ]:
            with self.subTest(path=path):
                self.assert_hits(path, snippet, [(rule, 1)])

    def test_tls_ssh_replacements_and_observations(self):
        self.assert_hits("nginx.conf", """
            ssl_ecdh_curve X25519:prime256v1;
            ssl_ecdh_curve X25519MLKEM768:X25519;
            ssl_protocols TLSv1 TLSv1.2;
            ssl_protocols TLSv1.2 TLSv1.3;
            ssl_ecdh_curve auto;
            # ssl_ecdh_curve X25519;
        """, [("classical-groups", 1), ("pq-observed", 2), ("legacy-tls", 3), ("tls-version-cap", 3)])
        self.assert_hits("sshd_config", """
            KexAlgorithms +curve25519-sha256
            KexAlgorithms -mlkem768x25519-sha256
            KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256
            KexAlgorithms curve25519-sha256,mlkem768x25519-sha256
            KexAlgorithms curve25519-sha256,unknown-custom
        """, [("classical-groups", 3), ("pq-observed", 4)])

    def test_explicit_transport_limits(self):
        self.assert_hits("main.go", """
            a := tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
            b := tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
            c := tls.Config{CurvePreferences: []tls.CurveID{customCurve, tls.X25519}}
        """, [("classical-groups", 1), ("pq-observed", 2)])
        self.assert_hits("app.py", """
            from ssl import TLSVersion as Version
            ctx.minimum_version = Version.TLSv1_2
            ctx.maximum_version = Version.TLSv1_2
            ctx.maximum_version = Version.MAXIMUM_SUPPORTED
        """, [("tls-version-cap", 3)])
        self.assert_hits("openssl.cnf", "MinProtocol = TLSv1.2\nMaxProtocol = TLSv1.2", [("tls-version-cap", 2)])

    def test_verification_option_must_be_explicit(self):
        self.assert_hits("token.py", """
            from jwt import decode as read
            a = read(token, options={"verify_signature": False})
            b = read(token, options={"verify_signature": True})
            c = read(token, options={"verify_signature": False, **runtime})
            d = read(token, options={**runtime, "verify_signature": False})
        """, [("jwt-unverified", 2), ("jwt-unverified", 5)])

    def test_comments_string_literals_and_docs(self):
        self.assert_hits("crypto.js", """
            const crypto = require("node:crypto");
            const howto = "crypto.publicEncrypt(opts, payload)";
            // crypto.publicEncrypt(opts, payload);
            /* crypto.publicEncrypt(opts, payload);
               crypto.publicEncrypt(opts, payload); */
            const url = "https://example.test"; crypto.publicEncrypt(opts, payload);
        """, [("rsa-transport", 6)])
        self.assert_hits("README.md", "`crypto.publicEncrypt(opts, payload)`", [])

    def test_private_key_label_without_content(self):
        data = "-----BEGIN OPENSSH PRIVATE KEY-----\nnever-return-this\n-----END OPENSSH PRIVATE KEY-----"
        self.assert_hits("old.key", data, [("private-key", 1)])
        self.assert_hits("embedded.py", 'KEY = """' + data + '"""', [("private-key", 1)])

    def test_manifest_direct_dependencies(self):
        self.assert_hits("package.json", """
            {
              "description": "node-forge",
              "dependencies": {
                "node-forge": "1.3.0"
              }
            }
        """, [("crypto-dependency", 4)])
        self.assert_hits("requirements.txt", "cryptography>=40\nfastapi\n# pycryptodome", [("crypto-dependency", 1)])
        self.assert_hits("package.json", """
            {
                "config": { "dependencies": {"node-forge": "unused"} },
                "dependencies": {"jose": "6"}
            }
        """, [("crypto-dependency", 3)])
        self.assert_hits("pyproject.toml", """
            [project]
            dependencies = [
                "cryptography>=40",
            ]
            classifiers = ["cryptography"]
            [project.optional-dependencies]
            extras = ["pynacl"]
        """, [("crypto-dependency", 3), ("crypto-dependency", 7)])
        self.assert_hits("go.mod", "go 1.24\nrequire (\n  golang.org/x/crypto v0.34.0\n)\nexclude (\n  golang.org/x/crypto v0.1.0\n)", [("crypto-dependency", 3)])
        with self.assertRaises(SyntaxError):
            detect("package.json", '{"oops":}')

    def test_shared_scope(self):
        self.assertTrue(supports(".ssh/config"))
        self.assertTrue(supports("Package.swift"))
        self.assertFalse(supports("notes/requirements.md"))
        self.assertFalse(supports("unknown/config"))
        self.assert_hits(".ssh/config", "KexAlgorithms curve25519-sha256", [("classical-groups", 1)])

    def test_apple_security_and_cryptokit(self):
        self.assert_hits("Apple.swift", '''
            let data = SecKeyCreateEncryptedData(
                publicKey,
                .rsaEncryptionOAEPSHA256,
                input, &error)
            let signature = SecKeyCreateSignature(key, .rsaSignatureMessagePSSSHA256, data, &err)
            let ss = SecKeyCopyKeyExchangeResult(key, .ecdhKeyExchangeStandardX963SHA256, peer, params, &err)
            let x = try XWingMLKEM768X25519.PrivateKey()
            let sign = try SecureEnclave.MLDSA65.PrivateKey()
            let aes = SymmetricKey(size: .bits256)
            let legacy = try SecureEnclave.P256.Signing.PrivateKey()
            let example = """
            try MLKEM768.OneTimePrivateKey()
            """
        ''', [("rsa-transport", 1), ("classical-signature", 5), ("classical-kex", 6),
              ("pq-observed", 7), ("pq-observed", 8), ("classical-signature", 10)])
        self.assert_hits("crypto.m", "SecKeyCreateEncryptedData(key, kSecKeyAlgorithmRSAEncryptionOAEPSHA256, data, &err);", [("rsa-transport", 1)])
        package = """
            .package(
                url: "https://github.com/apple/swift-crypto.git",
                from: "3.0.0"),
            .package(url: "https://github.com/apple/swift-certificates", from: "1.0.0"),
            .package(url: "https://github.com/example/swift-crypto", from: "1.0.0"),
        """
        self.assert_hits("Package.swift", package, [("crypto-dependency", 1), ("crypto-dependency", 4)])

    def test_positive_local_primitive(self):
        self.assert_hits("next.go", "k, err := mlkem.GenerateKey768()", [("pq-observed", 1)])
        self.assert_hits("settings.java", 'Signature.getInstance("ML-DSA-65");', [("pq-observed", 1)])

    def test_rule_contract(self):
        for key, rule in RULES.items():
            self.assertRegex(key, r"^[a-z0-9-]+$")
            self.assertEqual(set(rule), {"title", "severity", "category", "action"})
            self.assertIn(rule["severity"], {"high", "medium", "info"})
            self.assertTrue(all(isinstance(value, str) and value for value in rule.values()))


if __name__ == "__main__":
    unittest.main()
