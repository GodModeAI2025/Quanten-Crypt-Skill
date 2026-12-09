import sys
import unittest
from pathlib import Path
from textwrap import dedent

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/pq-transition/scripts"))
from pqtransition import polyglot


class PolyglotTests(unittest.TestCase):
    def check(self, path, source, expected):
        hits = polyglot.detect(path, dedent(source).lstrip("\n"))
        self.assertEqual(list(hits), expected)

    def test_php_operations_use_argument_roles(self):
        self.check("src/archive.php", """
            <?php
            openssl_public_encrypt($data, $wrapped, $pub, OPENSSL_PKCS1_OAEP_PADDING);
            $ok = openssl_verify(
                $data, $sig, $pub, "sha256WithRSAEncryption");
            openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA1);
            sodium_crypto_sign_detached($data, $signKey);
            sodium_crypto_kx_client_session_keys($keys, $peer);
            openssl_encrypt($data, 'des-ede3-cbc', $secret);
            password_hash($pw, PASSWORD_DEFAULT);
            hash_hmac('sha256', $msg, $key);
            openssl_encrypt($data, 'aes-256-gcm', $secret);
            openssl_sign($data, $sig, $unknown, 0);
        """, [("rsa-transport", 2), ("classical-signature", 3), ("weak-signature-hash", 5),
              ("classical-signature", 6), ("classical-kex", 7), ("legacy-cipher", 8)])

    def test_php_template_and_examples_are_inert(self):
        self.check("archive.phtml", """
            <p>openssl_public_encrypt($data, $enc, $key)</p>
            <?php
            // sodium_crypto_sign_detached($data, $key);
            /* openssl_sign($msg, $sig, $k); */
            $example = 'openssl_private_decrypt($data, $plain, $key)';
            $doc = <<<'DOC'
            openssl_public_encrypt($d,$e,$k);
            DOC;
            $app->openssl_public_encrypt($d,$e,$k);
            Vendor::openssl_public_encrypt($d,$e,$k);
            ?> <?= sodium_crypto_sign_verify_detached($sig,$msg,$key) ?>
        """, [("classical-signature", 11)])

    def test_ruby_key_receiver_and_role(self):
        self.check("app/store.rb", """
            require 'openssl'
            rsa = OpenSSL::PKey::RSA.new(pem)
            rsa.public_encrypt(data)
            rsa.sign_pss("SHA256", data, salt_length: :digest, mgf1_hash: "SHA256")
            ec = OpenSSL::PKey::EC.generate("prime256v1")
            ec.derive(peer)
            ec.sign("SHA1", message)
            OpenSSL::HMAC.hexdigest("SHA256", key, data)
            rsa = OtherService.new
            rsa.sign("SHA1", message)
            # rsa.public_encrypt(data)
            sample = "ec.sign('SHA1', msg)"
            literal = %q[ec.sign('SHA1', msg)]
            pattern = /ec.sign('SHA1', msg)/
        """, [("rsa-transport", 3), ("classical-signature", 4), ("classical-kex", 6),
              ("classical-signature", 7), ("weak-signature-hash", 7)])

    def test_php_concrete_signing_key_and_ecdh(self):
        self.check("main.php", """
            <?php
            $rsa = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);
            openssl_sign($msg, $sig, $rsa, OPENSSL_ALGO_SHA256);
            $ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC]);
            openssl_pkey_derive($peer, $ec);
            $rsa = other_key();
            openssl_sign($msg, $sig, $rsa, OPENSSL_ALGO_SHA256);
        """, [("classical-signature", 3), ("classical-kex", 5)])

    def test_jca_multiline_literal_role_and_provider(self):
        self.check("Service.kt", '''
            val k = javax.crypto.KeyAgreement
                .getInstance("DiffieHellman")
            val c = Cipher.getInstance(
                "RSA/ECB/OAEPWithSHA-256AndMGF1Padding", provider)
            val s = Signature.getInstance("SHA1withRSA")
            val p = Signature.getInstance(
                "ML-DSA-65")
            val hash = MessageDigest.getInstance("SHA-1")
            val mutable = Cipher.getInstance("RSA" + configuredMode)
            val sample = """Signature.getInstance("SHA1withRSA")"""
            /* KeyAgreement.getInstance("X25519") */
        ''', [("classical-kex", 1), ("rsa-transport", 3), ("classical-signature", 5),
              ("weak-signature-hash", 5), ("pq-observed", 6)])

    def test_webcrypto_and_node_typescript_without_electron(self):
        self.check("src/archive.ts", """
            import { publicEncrypt as wrap } from 'node:crypto';
            const sealed: Buffer = wrap(publicKey, record);
            const result: Promise<ArrayBuffer> = globalThis.crypto.subtle.wrapKey(
              "raw", key, receiverKey,
              { name: "RSA-OAEP" });
            window.crypto.subtle.deriveBits({ name: "ECDH", public: peer }, key, 256);
            crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"}, key, bytes);
            crypto.subtle.digest("SHA-256", bytes);
            const example = "wrap(publicKey, bytes)";
        """, [("rsa-transport", 2), ("rsa-transport", 3), ("classical-kex", 6),
              ("classical-signature", 7)])
