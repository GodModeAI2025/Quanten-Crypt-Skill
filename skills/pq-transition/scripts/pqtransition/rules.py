"""Static evidence from selected crypto APIs, manifests and configuration directives.

Python uses import-resolved syntax. Other languages use a small vocabulary of
line-local API patterns. These rules describe local choices, not reachability,
peer capabilities, or negotiated protocols. All results contain identifiers
and line numbers only.
"""

import ast
import json
import re
import warnings
from bisect import bisect_left
from pathlib import PurePath


def _rule(title, severity, category, action):
    return dict(title=title, severity=severity, category=category, action=action)


RULES = {
    "rsa-transport": _rule("RSA-Verschlüsselung oder Schlüsseltransport", "high", "Vertraulichkeit",
                           "Verwendungszweck und Schutzfrist klären. Bei Schlüsselumschlägen zuerst einen versionierten Leser testen."),
    "classical-kex": _rule("Klassischer Schlüsselaustausch", "high", "Vertraulichkeit",
                           "Protokoll und Gegenstellen bestimmen. Eine standardisierte Hybridgruppe im verwendeten Stack erproben."),
    "classical-signature": _rule("Klassisches Signaturverfahren", "medium", "Authentizität",
                                 "Aussteller, Verifizierer und Gültigkeitsdauer ermitteln. Eine zweite Algorithmuskennung erproben."),
    "classical-key": _rule("Klassischer Schlüssel mit offenem Verwendungszweck", "medium", "Schlüsselerzeugung",
                           "Die Schlüsselverwendung bis zur Verschlüsselung, Signatur oder Gegenstelle verfolgen."),
    "classical-groups": _rule("Gruppenliste enthält ausschließlich klassische Verfahren", "medium", "Transport",
                              "Die effektive Konfiguration und Hybridunterstützung beider Endpunkte prüfen."),
    "legacy-tls": _rule("Veraltete TLS-Protokollversion aktiviert", "high", "Transport",
                        "Die betroffenen Clients erfassen und die zulässigen Protokollversionen eingrenzen."),
    "tls-version-cap": _rule("TLS-Konfiguration schließt TLS 1.3 aus", "medium", "Transport",
                             "Den Grund der Obergrenze ermitteln und TLS 1.3 mit betroffenen Clients testen."),
    "jwt-unverified": _rule("JWT-Signaturprüfung beim Dekodieren deaktiviert", "high", "Authentizität",
                            "Den Datenfluss bis zur Autorisierung prüfen und vor der Nutzung der Claims eine Signaturprüfung nachweisen."),
    "legacy-cipher": _rule("Veraltete symmetrische Chiffre", "high", "Altverfahren",
                           "Anwendungszweck prüfen und bestehende Datensätze mit einem getesteten Übergangsleser migrieren."),
    "weak-signature-hash": _rule("Veraltete Hashfunktion im Signaturkontext", "high", "Authentizität",
                                 "Die Signaturerzeugung umstellen und die erforderliche Altverifikation getrennt testen."),
    "pq-observed": _rule("Post-Quanten-Verfahren im Code oder in einer Gruppenliste", "info", "Bestand",
                         "Die tatsächliche Verwendung mit einem Laufzeittest für genau diesen Pfad nachweisen."),
    "private-key": _rule("PEM-Markierung für privaten Schlüssel", "high", "Schlüsselmaterial",
                         "Herkunft und Nutzung lokal prüfen. Bei echtem Schlüssel die zuständige Schlüsselverwaltung einbeziehen."),
    "certificate": _rule("PEM-Markierung für Zertifikat", "info", "Bestand",
                         "Signaturverfahren, Gültigkeit und Austauschweg des Zertifikats lokal erfassen."),
    "crypto-dependency": _rule("Direkte Kryptografie-Abhängigkeit deklariert", "info", "Abhängigkeit",
                               "Version und verwendete APIs mit der Laufzeitumgebung abgleichen."),
}

_ASYMMETRIC = "cryptography.hazmat.primitives.asymmetric."
_HASHES = "cryptography.hazmat.primitives.hashes."
_SIGNING_ALGS = re.compile(r"(?:RS|PS|ES)(?:256|384|512)|EdDSA", re.I)


_SCOPES = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def _scoped_nodes(scope, outer):
    """Resolve unambiguous aliases separately in each lexical scope."""
    nodes, children = [], []
    bindings = {}
    pending = list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        nodes.append(node)
        if isinstance(node, _SCOPES):
            if hasattr(node, "name"):
                bindings.setdefault(node.name, set()).add(None)
            children.append(node)
            continue
        pending.extend(ast.iter_child_nodes(node))
        if isinstance(node, ast.Import):
            for item in node.names:
                root = item.name.split(".")[0]
                bindings.setdefault(item.asname or root, set()).add(item.name if item.asname else root)
        elif isinstance(node, ast.ImportFrom):
            for item in node.names:
                imported = node.module + "." + item.name if node.module and node.level == 0 else None
                bindings.setdefault(item.asname or item.name, set()).add(imported)
        elif isinstance(node, ast.arg):
            bindings.setdefault(node.arg, set()).add(None)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bindings.setdefault(node.id, set()).add(None)
    aliases = dict(outer)
    for key, values in bindings.items():
        if len(values) == 1 and None not in values:
            aliases[key] = next(iter(values))
        else:
            aliases.pop(key, None)
    for node in nodes:
        yield node, aliases
    for child in children:
        # Python method bodies skip the class namespace during lexical lookup.
        yield from _scoped_nodes(child, outer if isinstance(scope, ast.ClassDef) else aliases)


def _qualified(node, aliases):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name) and node.id in aliases:
        return ".".join([aliases[node.id]] + list(reversed(parts)))
    return ""


def _argument(call, name, position):
    value = next((kw.value for kw in call.keywords if kw.arg == name), None)
    if value is None and len(call.args) > position:
        value = call.args[position]
    return value


def _literal_string(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _disables_signature(node):
    if not isinstance(node, ast.Dict):
        return False
    for key, value in reversed(list(zip(node.keys, node.values))):
        if not isinstance(key, ast.Constant):
            return False  # A computed key or **mapping may override the flag.
        if key.value == "verify_signature":
            return isinstance(value, ast.Constant) and value.value is False
    return False


_PY_KEX = {
    _ASYMMETRIC + "ec.ECDH", _ASYMMETRIC + "dh.generate_parameters",
    _ASYMMETRIC + "x25519.X25519PrivateKey.generate",
    _ASYMMETRIC + "x448.X448PrivateKey.generate",
}
_PY_SIGN = {
    _ASYMMETRIC + "ec.ECDSA", _ASYMMETRIC + "dsa.generate_private_key",
    _ASYMMETRIC + "ed25519.Ed25519PrivateKey.generate",
    _ASYMMETRIC + "ed448.Ed448PrivateKey.generate",
    "Crypto.Signature.pss.new", "Crypto.Signature.pkcs1_15.new",
    "Crypto.Signature.eddsa.new", "Crypto.Signature.DSS.new",
}


def _python(text):
    with warnings.catch_warnings():
        # Parser diagnostics may contain literal values from the scanned file.
        warnings.simplefilter("ignore")
        tree = ast.parse(text)
    for call, aliases in _scoped_nodes(tree, {}):
        if isinstance(call, (ast.Assign, ast.AnnAssign)):
            targets = call.targets if isinstance(call, ast.Assign) else [call.target]
            version = _qualified(call.value, aliases)
            if (version in {"ssl.TLSVersion.TLSv1", "ssl.TLSVersion.TLSv1_1", "ssl.TLSVersion.TLSv1_2"}
                    and any(isinstance(t, ast.Attribute) and t.attr == "maximum_version" for t in targets)):
                yield "tls-version-cap", call.lineno
        if not isinstance(call, ast.Call):
            continue
        name = _qualified(call.func, aliases)
        if name.startswith("Cryptodome."):
            name = "Crypto." + name[len("Cryptodome."):]
        if name in _PY_KEX:
            yield "classical-kex", call.lineno
        elif name in _PY_SIGN:
            yield "classical-signature", call.lineno
        elif name in {_ASYMMETRIC + "rsa.generate_private_key", _ASYMMETRIC + "ec.generate_private_key",
                      "Crypto.PublicKey.RSA.generate", "Crypto.PublicKey.ECC.generate"}:
            yield "classical-key", call.lineno
        elif name in {"Crypto.Cipher.PKCS1_OAEP.new", "Crypto.Cipher.PKCS1_v1_5.new"}:
            yield "rsa-transport", call.lineno
        elif name in {"Crypto.Cipher.DES.new", "Crypto.Cipher.DES3.new", "Crypto.Cipher.ARC4.new"}:
            yield "legacy-cipher", call.lineno
        elif name == "jwt.encode" and _SIGNING_ALGS.fullmatch(_literal_string(_argument(call, "algorithm", 2))):
            yield "classical-signature", call.lineno
        elif name == "jwt.decode" and _disables_signature(_argument(call, "options", 3)):
            yield "jwt-unverified", call.lineno
        if not isinstance(call.func, ast.Attribute):
            continue
        role = call.func.attr
        if role not in {"sign", "verify", "encrypt", "decrypt"}:
            continue
        # Resolve padding/hash constructors in arguments only. An untyped
        # "key.encrypt(...)" alone does not establish a public-key algorithm.
        args = [*call.args, *(kw.value for kw in call.keywords)]
        names = {_qualified(node.func, aliases) for arg in args for node in ast.walk(arg)
                 if isinstance(node, ast.Call)}
        padding = _ASYMMETRIC + "padding."
        if role in {"sign", "verify"}:
            if names.intersection({padding + "PSS", padding + "PKCS1v15"}):
                yield "classical-signature", call.lineno
            if names.intersection({_HASHES + "SHA1", _HASHES + "MD5"}):
                yield "weak-signature-hash", call.lineno
        elif names.intersection({padding + "OAEP", padding + "PKCS1v15"}):
            yield "rsa-transport", call.lineno


def _patterns(*items):
    return [(re.compile(pattern), rule) for rule, pattern in items]


# A match starts at a code token. Quoted parameters narrow the relevant API.
_JS = _patterns(
    ("classical-key", r"""\bgenerateKeyPair(?:Sync)?\s*\(\s*['"](?:rsa|rsa-pss|ec)['"]"""),
    ("rsa-transport", r"\b(?:publicEncrypt|privateDecrypt)\s*\("),
    ("classical-kex", r"""\b(?:createECDH|createDiffieHellman)\s*\(|\bgenerateKeyPair(?:Sync)?\s*\(\s*['"](?:x25519|x448|dh)['"]"""),
    ("classical-signature", r"""\b(?:createSign|createVerify)\s*\(\s*['"]RSA[-\w]+['"]|\bgenerateKeyPair(?:Sync)?\s*\(\s*['"](?:ed25519|ed448|dsa)['"]"""),
    ("pq-observed", r"""\bgenerateKeyPair(?:Sync)?\s*\(\s*['"]ml-(?:kem-(?:512|768|1024)|dsa-(?:44|65|87))['"]"""),
)
_GO_CURVE = r"tls\.(?:X25519|CurveP256|CurveP384|CurveP521)"
_GO = _patterns(
    ("classical-key", r"\brsa\.GenerateKey\s*\("),
    ("rsa-transport", r"\brsa\.(?:Encrypt|Decrypt)(?:OAEP|PKCS1v15)\s*\("),
    ("classical-kex", r"\becdh\.(?:X25519|P256|P384|P521)\s*\("),
    ("classical-groups", rf"\bCurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{{\s*{_GO_CURVE}(?:\s*,\s*{_GO_CURVE})*\s*,?\s*\}}"),
    ("classical-signature", r"\b(?:rsa\.(?:Sign|Verify)(?:PSS|PKCS1v15)|(?:ed25519|ecdsa)\.(?:Sign|Verify)(?:ASN1)?)\s*\("),
    ("legacy-cipher", r"\b(?:des\.(?:NewCipher|NewTripleDESCipher)|rc4\.NewCipher)\s*\("),
    ("pq-observed", r"\b(?:mlkem\.(?:GenerateKey|NewDecapsulationKey)(?:768|1024)\s*\(|tls\.X25519MLKEM768\b)"),
)
_JVM = _patterns(
    ("classical-key", r'\bKeyPairGenerator\.getInstance\s*\(\s*"(?i:RSA|EC)"'),
    ("rsa-transport", r'\bCipher\.getInstance\s*\(\s*"(?i:RSA(?:/[^"]+)?)"'),
    ("classical-kex", r'\bKeyAgreement\.getInstance\s*\(\s*"(?i:DH|ECDH|X25519|X448|XDH)"'),
    ("classical-signature", r'\bSignature\.getInstance\s*\(\s*"(?i:SHA[\w-]*with(?:RSA[\w/-]*|ECDSA|DSA)|EdDSA|Ed25519|Ed448|RSASSA-PSS)"'),
    ("weak-signature-hash", r'\bSignature\.getInstance\s*\(\s*"(?i:(?:SHA-?1|MD5)with(?:RSA|DSA|ECDSA))"'),
    ("legacy-cipher", r'\bCipher\.getInstance\s*\(\s*"(?i:DES|DESede|RC4)(?:/[^"]+)?"'),
    ("pq-observed", r'\b(?:Signature|KEM|KeyPairGenerator)\.getInstance\s*\(\s*"(?i:ML-KEM(?:-(?:512|768|1024))?|ML-DSA(?:-(?:44|65|87))?|SLH-DSA(?:-[\w-]+)?)"'),
)
_DOTNET = _patterns(
    ("classical-key", r"\bRSA\.Create\s*\("),
    ("rsa-transport", r"\bRSAEncryptionPadding\.(?:OaepSHA(?:1|256|384|512)|Pkcs1)\b"),
    ("classical-kex", r"\bECDiffieHellman\.Create\s*\("),
    ("classical-signature", r"\b(?:RSASignaturePadding\.(?:Pkcs1|Pss)\b|ECDsa\.Create\s*\()"),
    ("legacy-cipher", r"\b(?:DES|TripleDES|RC2)\.Create\s*\("),
    ("pq-observed", r"\b(?:MLKem|MLDsa|SlhDsa)\.GenerateKey\s*\("),
)
_SWIFT = _patterns(
    ("classical-kex", r"\b(?:Curve25519|P256|P384|P521)\.KeyAgreement\.PrivateKey\s*\("),
    ("classical-signature", r"\b(?:Curve25519|P256|P384|P521)\.Signing\.PrivateKey\s*\("),
    ("rsa-transport", r"\bSecKeyAlgorithm\.rsaEncryption(?:OAEPSHA(?:1|224|256|384|512)|PKCS1)\b"),
    ("pq-observed", r"\b(?:(?:MLKEM(?:768|1024)|XWingMLKEM768X25519)\.(?:OneTimePrivateKey|PrivateKey|PublicKey)|MLDSA(?:65|87)\.(?:PrivateKey|PublicKey))\s*\("),
    ("pq-observed", r"\bXWingMLKEM768X25519_SHA256_AES_GCM_256\b"),
)
_SEC_KEY_CALL = r"\s*\(\s*[^,()]{1,256},\s*(?:SecKeyAlgorithm)?\."
_APPLE_CALLS = _patterns(
    ("rsa-transport", r"\bSecKeyCreate(?:Encrypted|Decrypted)Data" + _SEC_KEY_CALL + r"rsaEncryption(?:OAEPSHA(?:1|224|256|384|512)(?:AESGCM)?|PKCS1|Raw)\b"),
    ("classical-signature", r"\bSecKey(?:Create|Verify)Signature" + _SEC_KEY_CALL + r"(?:rsaSignature|ecdsaSignature)(?:Message|Digest)[A-Za-z0-9]+\b"),
    ("weak-signature-hash", r"\bSecKey(?:Create|Verify)Signature" + _SEC_KEY_CALL + r"(?:rsaSignature|ecdsaSignature)(?:Message|Digest)[A-Za-z0-9]*SHA1\b"),
    ("classical-kex", r"\bSecKeyCopyKeyExchangeResult" + _SEC_KEY_CALL + r"ecdhKeyExchange(?:Standard|Cofactor)(?:X963SHA(?:1|224|256|384|512))?\b"),
)
_SPM = re.compile(r'\.package\s*\(\s*(?:name\s*:\s*"[^"\n]*"\s*,\s*)?url\s*:\s*"https://github\.com/apple/swift-(?:crypto|certificates)(?:\.git)?/?"', re.I)
_C = _patterns(
    ("rsa-transport", r"\bkSecKeyAlgorithmRSAEncryption(?:OAEPSHA(?:1|224|256|384|512)(?:AESGCM)?|PKCS1|Raw)\b"),
    ("classical-signature", r"\bkSecKeyAlgorithm(?:RSA|ECDSA)Signature(?:Message|Digest)[A-Za-z0-9]+\b"),
    ("classical-kex", r"\bkSecKeyAlgorithmECDHKeyExchange(?:Standard|Cofactor)(?:X963SHA(?:1|224|256|384|512))?\b"),
    ("rsa-transport", r"\b(?:RSA_public_encrypt|RSA_private_decrypt)\s*\(|\bEVP_PKEY_CTX_set_rsa_padding\s*\([^,]+,\s*RSA_PKCS1_OAEP_PADDING\b"),
    ("classical-kex", r"\b(?:ECDH_compute_key|DH_compute_key(?:_padded)?)\s*\("),
    ("classical-signature", r"\b(?:RSA|ECDSA|DSA)_(?:sign|verify)\s*\("),
    ("legacy-cipher", r"\bEVP_(?:des_(?:cbc|ecb|ede3_cbc)|rc4)\s*\("),
)
_RUST = _patterns(
    ("classical-kex", r"\bx25519_dalek::(?:StaticSecret|EphemeralSecret)::\w+\s*\("),
    ("classical-signature", r"\bed25519_dalek::SigningKey::\w+\s*\("),
    ("rsa-transport", r"\brsa::Oaep::new\b"),
)
_LANGUAGES = {
    **dict.fromkeys((".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".tsx", ".jsx"), _JS),
    **dict.fromkeys((".java", ".kt", ".kts"), _JVM),
    **dict.fromkeys((".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".mm"), _C),
    ".go": _GO, ".cs": _DOTNET, ".swift": _SWIFT, ".rs": _RUST,
}

_LEXEMES = re.compile(r'''//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"{3}[\s\S]*?(?:"{3}|\Z)|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*(?:`|\Z)''')
_NON_NEWLINE = re.compile(r"[^\n]")


def _code(text, patterns, swift, spm):
    # Keep offsets and newlines stable in both views; check the first
    # character against the token view to discard examples inside strings.
    clean = _LEXEMES.sub(lambda m: _NON_NEWLINE.sub(" ", m[0]) if m[0].startswith("/") else m[0], text)
    tokens = _LEXEMES.sub(lambda m: _NON_NEWLINE.sub(" ", m[0]), text)
    if swift:
        newlines = [m.start() for m in re.finditer("\n", text)]
        for regex, rule in _APPLE_CALLS:
            for match in regex.finditer(tokens):
                yield rule, bisect_left(newlines, match.start()) + 1
        if spm:
            for match in _SPM.finditer(clean):
                if tokens[match.start()] == ".":
                    yield "crypto-dependency", bisect_left(newlines, match.start()) + 1
    for number, (line, code) in enumerate(zip(clean.split("\n"), tokens.split("\n")), 1):
        for regex, rule in patterns:
            if any(code[m.start()] != " " for m in regex.finditer(line)):
                yield rule, number


_TLS_CLASSICAL = {"x25519", "x448", "prime256v1", "secp256r1", "secp384r1", "secp521r1",
                  "p-256", "p-384", "p-521", *(f"ffdhe{size}" for size in (2048, 3072, 4096, 6144, 8192))}
_SSH_CLASSICAL = re.compile(r"curve25519-sha256(?:@libssh\.org)?|ecdh-sha2-nistp(?:256|384|521)|diffie-hellman-(?:group(?:1|14|15|16|17|18)|group-exchange)-sha(?:1|256|512)")
_TLS_HYBRID = {"x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024"}
_SSH_HYBRID = {"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}


def _config(text):
    for number, line in enumerate(text.split("\n"), 1):
        match = re.fullmatch(r"\s*([\w]+)[\s=]+([^;#]+?)\s*;?\s*(?:#.*)?", line)
        if not match:
            continue
        name, value = (part.casefold().strip() for part in match.groups())
        old_versions = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"}
        if name == "ssl_protocols":
            versions = set(value.split())
            if versions & old_versions:
                yield "legacy-tls", number
            if versions and versions <= old_versions | {"tlsv1.2"}:
                yield "tls-version-cap", number
        elif name == "maxprotocol" and value in old_versions | {"tlsv1.2"}:
            yield "tls-version-cap", number
        elif name in {"ssl_ecdh_curve", "groups", "curves", "kexalgorithms"}:
            ssh = name == "kexalgorithms"
            if value.startswith(("-", "+", "^")):
                continue
            groups = {g.strip() for g in value.split("," if ssh else ":")}
            if groups & (_SSH_HYBRID if ssh else _TLS_HYBRID):
                yield "pq-observed", number
            elif (all(_SSH_CLASSICAL.fullmatch(g) for g in groups) if ssh else groups <= _TLS_CLASSICAL):
                yield "classical-groups", number


_PACKAGES = {
    "npm": {"node-forge", "crypto-js", "jose", "libsodium-wrappers", "tweetnacl", "@noble/post-quantum"},
    "python": {"cryptography", "pycryptodome", "pycryptodomex", "pynacl", "pyopenssl", "pqcrypto"},
    "rust": {"openssl", "rustls", "rsa", "ed25519-dalek", "x25519-dalek", "ml-kem", "ml-dsa"},
    "go": {"golang.org/x/crypto", "github.com/cloudflare/circl"},
}


_JSON_SPACE = re.compile(r"[ \t\n\r]*")
_JSON = json.JSONDecoder()


def _members(text, start):
    """Yield immediate object members with source offsets, after validation."""
    i = _JSON_SPACE.match(text, start + 1).end()
    while text[i] != "}":
        key_at = i
        key, i = _JSON.raw_decode(text, i)
        colon = _JSON_SPACE.match(text, i).end()
        value_at = _JSON_SPACE.match(text, colon + 1).end()
        value, i = _JSON.raw_decode(text, value_at)
        yield key, key_at, value, value_at
        i = _JSON_SPACE.match(text, i).end()
        if text[i] == ",":
            i = _JSON_SPACE.match(text, i + 1).end()


def _npm(text):
    try:
        manifest = json.loads(text)
    except ValueError:
        raise SyntaxError("Ungültiges JSON-Manifest") from None
    if not isinstance(manifest, dict):
        raise SyntaxError("JSON-Objekt als Paketmanifest erwartet")
    start = _JSON_SPACE.match(text).end()
    sections = {"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}
    for key, _, value, offset in _members(text, start):
        if key in sections and isinstance(value, dict):
            for package, pos, _, _ in _members(text, offset):
                if package in _PACKAGES["npm"]:
                    yield "crypto-dependency", text.count("\n", 0, pos) + 1


def _manifest(name, text):
    if name == "package.json":
        yield from _npm(text)
        return
    section = ""
    in_require = in_array = False
    for number, line in enumerate(text.split("\n"), 1):
        line = line.partition("#")[0].strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            in_array = False
        if name.startswith("requirements") and name.endswith((".txt", ".in")):
            package = re.match(r"[A-Za-z0-9._-]+", line)
            found = package and package[0].casefold() in _PACKAGES["python"]
        elif name == "go.mod":
            declaration = line.partition("//")[0].strip()
            if declaration.endswith("("):
                in_require = declaration.split("(")[0].strip() == "require"
            elif declaration == ")":
                in_require = False
            if declaration.startswith("require "):
                declaration = declaration[8:].strip()
            elif not in_require:
                continue
            parts = declaration.split()
            found = len(parts) == 2 and parts[0] in _PACKAGES["go"] and parts[1].startswith("v")
        elif name == "cargo.toml" and section.split(".")[-1] in {"dependencies", "dev-dependencies", "build-dependencies"}:
            found = line.partition("=")[0].strip('"\' ') in _PACKAGES["rust"]
        elif name == "pyproject.toml" and section.startswith("tool.poetry.") and section.endswith("dependencies"):
            found = line.partition("=")[0].strip('"\' ').casefold() in _PACKAGES["python"]
        elif name == "pyproject.toml" and section in {"project", "project.optional-dependencies"}:
            assignment = re.match(r"([\w-]+)\s*=\s*\[", line)
            if assignment:
                in_array = section == "project.optional-dependencies" or assignment[1] == "dependencies"
            candidates = re.findall(r"""["']([\w.-]+)(?=[ \t\[=~<>!;@"'])""", line) if in_array else []
            found = any(package.casefold() in _PACKAGES["python"] for package in candidates)
            if line.endswith("]"):
                in_array = False
        else:
            found = False
        if found:
            yield "crypto-dependency", number


_PEM = re.compile(r"""(?:^[ \t]*|["'`])-----BEGIN (?:((?:[A-Z0-9]+ )*PRIVATE KEY)|(CERTIFICATE))-----""")


def _kind(path):
    file = PurePath(path)
    name = file.name.casefold()
    suffix = file.suffix.casefold()
    if suffix == ".py" or suffix in _LANGUAGES:
        return suffix
    if (suffix in {".conf", ".cnf", ".cfg"} or name in {"sshd_config", "ssh_config"}
            or (name == "config" and file.parent.name == ".ssh")):
        return "config"
    if (name in {"package.json", "go.mod", "cargo.toml", "pyproject.toml"}
            or (name.startswith("requirements") and suffix in {".txt", ".in"})):
        return "manifest"
    return None


def supports(path: str) -> bool:
    """Whether the detector inspects this source, configuration or manifest."""
    return _kind(path) is not None


def detect(path: str, text: str):
    """Return unique (rule ID, 1-based line) pairs ordered by location."""
    kind = _kind(path)
    hits = set()
    if "-----BEGIN " in text:
        for number, line in enumerate(text.split("\n"), 1):
            if line.lstrip().startswith(("#", "//", "/*", "*")):
                continue
            match = _PEM.search(line)
            if match:
                hits.add(("private-key" if match[1] else "certificate", number))
    if kind == ".py":
        hits.update(_python(text))
    elif kind in _LANGUAGES:
        hits.update(_code(text, _LANGUAGES[kind], kind == ".swift",
                          PurePath(path).name == "Package.swift"))
    elif kind == "config":
        hits.update(_config(text))
    elif kind == "manifest":
        hits.update(_manifest(PurePath(path).name.casefold(), text))
    return sorted(hits, key=lambda hit: (hit[1], hit[0]))
