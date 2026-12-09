"""Syntax-local evidence for PHP, Ruby, the JVM and JavaScript/TypeScript."""

import re
from pathlib import PurePath

from .electron import crypto_observations


_PHP = {".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".inc"}
_JVM = {".java", ".kt", ".kts"}
_JS = {".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx"}
_PHP_OPEN = re.compile(r"<\?(?:php\b|=)", re.I)
_STRINGS = r'''"(?:\\[\s\S]|[^"\\])*(?:"|\Z)|'(?:\\[\s\S]|[^'\\])*(?:'|\Z)'''
_TOKENS = r"\s+|::|->|=>|[A-Za-z_$][\w$]*|[0-9]+|."
# Literal bodies such as PHP nowdocs and JVM text blocks are opaque tokens.
_HEREDOC = r'''(?P<doc><<<[ \t]*["']?(?P<label>[A-Za-z_]\w*)["']?[ \t]*\r?\n[\s\S]*?(?:^[ \t]*(?P=label)\b|\Z))'''
_LEX = {
    "php": re.compile(r"(?P<skip>//[^\n]*?(?=\?>|\n|\Z)|/\*[\s\S]*?(?:\*/|\Z)|\#(?!\[)[^\n]*?(?=\?>|\n|\Z))|"
                      + _HEREDOC + r"|\?>|" + _STRINGS + "|" + _TOKENS, re.M),
    "jvm": re.compile(r'(?P<skip>//[^\n]*|/\*[\s\S]*?(?:\*/|\Z))|(?P<doc>"""[\s\S]*?(?:"""|\Z))|'
                      + _STRINGS + "|" + _TOKENS),
    "ruby": re.compile(r"(?P<skip>\#[^\n]*|^=begin\b[\s\S]*?(?:^=end\b|\Z))|"
                       r'''(?P<doc><<[-~]?["']?(?P<label>[A-Za-z_]\w*)["']?[ \t]*\r?\n[\s\S]*?(?:^[ \t]*(?P=label)\b|\Z))|'''
                       r"(?P<percent>%[qQwWiIrxs][^\w\s]|%[\[({<])|"
                       + _STRINGS + "|" + _TOKENS, re.M),
}


def supports(path):
    return PurePath(path).suffix.lower() in _PHP | _JVM | _JS | {".rb"}


def _literal_end(text, start, opening):
    closing = {"{": "}", "(": ")", "[": "]", "<": ">"}.get(opening, opening)
    depth, i = 1, start
    while i < len(text):
        char = text[i]
        i += 1
        if char == "\\":
            i = min(len(text), i + 1)
        elif char == closing:
            depth -= 1
            if not depth:
                break
        elif char == opening:
            depth += 1
    return i


def _tokens(text, language):
    words, lines = [], []
    pos, line = 0, 1
    in_code = language != "php"
    while pos < len(text):
        if not in_code:
            opening = _PHP_OPEN.search(text, pos)
            if not opening:
                break
            line += text.count("\n", pos, opening.end())
            pos, in_code = opening.end(), True
            continue
        token = _LEX[language].match(text, pos)
        value = token[0]
        end = token.end()
        ruby_regexp = language == "ruby" and value == "/" and (not words or words[-1] in {"=", "(", "[", ",", "return", "when"})
        if language == "php" and value == "?>":
            in_code = False
        elif token.lastgroup == "percent" or ruby_regexp:
            end = _literal_end(text, end, value[-1])
            words.append("<literal>")
            lines.append(line)
        elif not value.isspace() and token.lastgroup != "skip":
            words.append("<literal>" if token.lastgroup == "doc" else value)
            lines.append(line)
        line += text.count("\n", pos, end)
        pos = end
    return words, lines


def _literal(token):
    if len(token) > 1 and token[0] in ('"', "'") and token[-1] == token[0]:
        return token[1:-1].lower()
    return ""


def _jvm(words, lines):
    for i, api in enumerate(words):
        if words[i+1:i+4] != [".", "getInstance", "("] or i+5 >= len(words) or words[i+5] not in {")", ","}:
            continue
        alg = _literal(words[i+4])
        if api == "KeyAgreement" and alg in {"dh", "diffiehellman", "ecdh", "x25519", "x448", "xdh"}:
            yield "classical-kex", lines[i]
        elif api == "Cipher":
            base = alg.split("/", 1)[0]
            if base == "rsa":
                yield "rsa-transport", lines[i]
            elif base in {"des", "desede", "rc4", "arcfour"}:
                yield "legacy-cipher", lines[i]
        elif api == "Signature":
            if (re.fullmatch(r"(?:sha[\w-]*|md5|none)with(?:rsa[\w/-]*|ecdsa|dsa)(?:inp1363format)?", alg)
                    or alg in {"eddsa", "ed25519", "ed448", "rsassa-pss"}):
                yield "classical-signature", lines[i]
                if re.match(r"(?:sha-?1|md5)with", alg):
                    yield "weak-signature-hash", lines[i]
        elif api == "KeyPairGenerator" and alg in {"rsa", "ec"}:
            yield "classical-key", lines[i]
        pq_sig = re.fullmatch(r"ml-dsa(?:-(?:44|65|87))?|slh-dsa(?:-[\w-]+)?", alg)
        pq_kem = re.fullmatch(r"ml-kem(?:-(?:512|768|1024))?", alg)
        if ((api in {"Signature", "KeyPairGenerator"} and pq_sig)
                or (api in {"KEM", "KeyPairGenerator"} and pq_kem)):
            yield "pq-observed", lines[i]


_PHP_CALLS = {
    "openssl_public_encrypt": "rsa-transport", "openssl_private_decrypt": "rsa-transport",
    "openssl_dh_compute_key": "classical-kex", "sodium_crypto_scalarmult": "classical-kex",
    "sodium_crypto_kx_client_session_keys": "classical-kex", "sodium_crypto_kx_server_session_keys": "classical-kex",
    "sodium_crypto_sign": "classical-signature", "sodium_crypto_sign_open": "classical-signature",
    "sodium_crypto_sign_detached": "classical-signature", "sodium_crypto_sign_verify_detached": "classical-signature",
}


def _arguments(words, start):
    """Return token slices for arguments, bounded for large generated sources."""
    result, depth, begin = [], 0, start
    for i in range(start, min(start + 384, len(words))):
        value = words[i]
        if depth == 0:
            if value == ")":
                return result + [words[begin:i]]
            if value == ",":
                result.append(words[begin:i])
                begin = i+1
        if value in ("(", "[", "{"):
            depth += 1
        elif value in (")", "]", "}"):
            depth -= 1
    return []


def _php_key_type(config):
    if len(config) != 1:
        return ""
    array = config[0]
    if array[:1] == ["["] and array[-1:] == ["]"]:
        entries = array[1:-1]
    elif array[:2] == ["array", "("] and array[-1:] == [")"]:
        entries = array[2:-1]
    else:
        return ""
    kind = ""
    for pair in _arguments(entries + [")"], 0):
        if not pair:
            continue
        if len(pair) < 3 or not _literal(pair[0]) or pair[1] != "=>":
            return ""
        if _literal(pair[0]) == "private_key_type":
            kind = pair[2] if len(pair) == 3 else ""
    return kind


def _php(words, lines):
    # Track directly constructed classical keys within simple straight-line assignments.
    key_types = {}
    for i, name in enumerate(words):
        name = name.lower()
        if name in {"function", "fn", "if", "elseif", "else", "switch", "catch", "for", "while", "}"}:
            key_types.clear()
        if name.startswith("$") and words[i+1:i+2] == ["="]:
            key_types.pop(words[i], None)
            if words[i+2:i+4] == ["openssl_pkey_new", "("]:
                key_types[words[i]] = _php_key_type(_arguments(words, i+4))
        if not name.startswith(("sodium_crypto_", "openssl_")) or words[i+1:i+2] != ["("]:
            continue
        if i and (words[i-1].lower() in {"->", "::", "function"} or
                  (words[i-1] == "\\" and i > 1 and re.fullmatch(r"\w+", words[i-2]) and words[i-2] != "return")):
            continue
        if name in _PHP_CALLS:
            yield _PHP_CALLS[name], lines[i]
        elif name in {"openssl_encrypt", "openssl_decrypt", "openssl_sign", "openssl_verify", "openssl_pkey_derive"}:
            args = _arguments(words, i+2)
            if name == "openssl_pkey_derive":
                if (len(args) >= 2 and len(args[1]) == 1 and
                        key_types.get(args[1][0]) in {"OPENSSL_KEYTYPE_EC", "OPENSSL_KEYTYPE_DH", "OPENSSL_KEYTYPE_X25519"}):
                    yield "classical-kex", lines[i]
                continue
            if name in {"openssl_encrypt", "openssl_decrypt"}:
                if len(args) >= 2 and len(args[1]) == 1 and re.fullmatch(r"des(?:-ede3?)?(?:-(?:cbc|ecb|cfb|ofb))?|rc4", _literal(args[1][0])):
                    yield "legacy-cipher", lines[i]
                continue
            # A bare digest identifies the hash, but cannot identify the key type.
            if len(args) < 3 or any(":" in arg or arg[:3] == [".", ".", "."] for arg in args):
                continue
            algorithm = args[3][0].lower() if len(args) > 3 and len(args[3]) == 1 else ""
            digest = _literal(algorithm) or algorithm
            if ((len(args[2]) == 1 and key_types.get(args[2][0]) in {"OPENSSL_KEYTYPE_RSA", "OPENSSL_KEYTYPE_EC",
                                                                     "OPENSSL_KEYTYPE_ED25519", "OPENSSL_KEYTYPE_DSA"})
                    or re.fullmatch(r"(?:sha[\w-]*|md5)withrsaencryption|rsa-(?:sha[\w-]*|md5)", digest)
                    or (len(args) > 4 and args[4] in (["OPENSSL_PKCS1_PSS_PADDING"], ["OPENSSL_PKCS1_PADDING"]))):
                yield "classical-signature", lines[i]
            if len(args) == 3 or digest in {"md5", "sha1", "sha-1", "openssl_algo_sha1", "openssl_algo_md5",
                                           "sha1withrsaencryption", "md5withrsaencryption", "rsa-sha1", "rsa-md5"}:
                yield "weak-signature-hash", lines[i]


def _ruby(words, lines):
    key_types = {}
    for i, value in enumerate(words):
        if value in {"class", "module", "def", "end", "if", "else", "elsif", "case", "rescue", "do", "unless"}:
            key_types.clear()
        if words[i+1:i+2] == ["="]:
            key_types.pop(value, None)
            if words[i+2:i+6] == ["OpenSSL", "::", "PKey", "::"] and words[i+7:i+8] == ["."]:
                kind = words[i+6]
                if kind in {"RSA", "EC", "DH", "DSA"} and words[i+8:i+9] in (["new"], ["generate"]):
                    key_types[value] = kind
        kind = key_types.get(value)
        if not kind or words[i+1:i+2] != ["."] or i+2 >= len(words):
            continue
        method = words[i+2]
        if kind == "RSA" and method in {"public_encrypt", "private_decrypt", "encrypt", "decrypt"}:
            yield "rsa-transport", lines[i]
        elif kind in {"EC", "DH"} and method in {"derive", "dh_compute_key", "compute_key"}:
            yield "classical-kex", lines[i]
        elif kind in {"RSA", "EC", "DSA"} and method in {"sign", "verify", "sign_pss", "verify_pss"}:
            yield "classical-signature", lines[i]
            first = i+4 if words[i+3:i+4] == ["("] else i+3
            if first < len(words) and _literal(words[first]) in {"sha1", "sha-1", "md5"}:
                yield "weak-signature-hash", lines[i]


def detect(path, text, *, js_crypto=True):
    suffix = PurePath(path).suffix.lower()
    if suffix in _JS:
        return crypto_observations(text) if js_crypto else []
    if not supports(path):
        return []
    if suffix in _PHP:
        hits = _php(*_tokens(text, "php"))
    elif suffix in _JVM:
        hits = _jvm(*_tokens(text, "jvm"))
    else:
        hits = _ruby(*_tokens(text, "ruby"))
    return sorted(set(hits), key=lambda hit: (hit[1], hit[0]))
