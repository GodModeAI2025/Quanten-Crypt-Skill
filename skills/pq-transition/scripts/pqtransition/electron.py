"""Static Electron evidence. Inputs are supplied by the inventory; no I/O or JS evaluation."""

import json
import re
from array import array
from bisect import bisect_right
from pathlib import PurePosixPath


def _rule(title, category, severity, action):
    return dict(title=title, category=category, severity=severity, action=action)


def _pref(title, action):
    return _rule(title, "Electron-Fensterisolation", "medium",
                 action + " Die Einstellung ist als Literal belegt. Geladene Inhalte und wirksame Laufzeitwerte separat prüfen.")


RULES = {
    "electron-rsa-transport": _rule("Electron-Code verwendet RSA für Verschlüsselung oder Schlüsseltransport",
                                    "Vertraulichkeit", "high",
                                    "Schutzdauer, Empfänger und Schlüsselumschlag ermitteln. Die statische API-Stelle lässt die tatsächliche Nutzung offen."),
    "electron-classical-signature": _rule("Klassische Signatur-API im Electron-Code", "Authentizität", "medium",
                                          "Aussteller und Verifizierer bis zur Paketgrenze verfolgen. Algorithmus und Kompatibilität in der ausgelieferten Laufzeit bestätigen."),
    "electron-classical-kex": _rule("Klassischer Schlüsselaustausch im Electron-Code", "Vertraulichkeit", "high",
                                    "Peer und Datenweg ermitteln und Hybridunterstützung beider Seiten testen. Die Fundstelle beschreibt den Anwendungscode, die TLS-Aushandlung bleibt offen."),
    "electron-node-integration": _pref("BrowserWindow aktiviert die Node-Integration", "Den benötigten API-Umfang des Renderers erfassen und eine begrenzte Preload-Schnittstelle testen."),
    "electron-context-isolation": _pref("BrowserWindow deaktiviert die Kontextisolation", "Die Kommunikation über eine explizite contextBridge-Schnittstelle mit aktivierter Isolation testen."),
    "electron-sandbox": _pref("BrowserWindow deaktiviert die Renderer-Sandbox", "Benötigte Preload-Funktionen mit aktivierter Renderer-Sandbox prüfen."),
    "electron-web-security": _pref("BrowserWindow deaktiviert die Web-Sicherheitsprüfungen", "Zugriffe auf andere Ursprünge erfassen und einen Betrieb mit aktivierten Browserprüfungen testen."),
}

_SOURCE = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx"}
_MODULES = {"electron", "electron/main", "electron/renderer", "crypto", "node:crypto"}
_PREFS = {
    "nodeIntegration": ("true", "electron-node-integration"),
    "contextIsolation": ("false", "electron-context-isolation"),
    "sandbox": ("false", "electron-sandbox"),
    "webSecurity": ("false", "electron-web-security"),
}


def manifest(text: str, *, packaged=False):
    """Recognize direct Electron dependencies or a caller-confirmed app package."""
    try:
        data = json.loads(text)
    except ValueError:
        raise SyntaxError("Ungültiges Paketmanifest") from None
    if not isinstance(data, dict):
        raise SyntaxError("Paketmanifest muss ein JSON-Objekt sein")
    direct = any(isinstance(data.get(s), dict) and isinstance(data[s].get("electron"), str)
                 for s in ("dependencies", "devDependencies", "optionalDependencies"))
    if not (packaged or direct):
        return None
    main = data.get("main", "index.js")
    if isinstance(main, str) and main and len(main) <= 1024:
        path = PurePosixPath(main)
        if (not path.is_absolute() and ".." not in path.parts and path.parts
                and not re.search(r"[\\:\x00-\x1f\x7f]", main)):
            return {"main": path.as_posix()}
    return {"main": ""}


# A bounded lexer is enough for literal-call evidence. Templates, comments and
# regex contents are opaque. Token line numbers are retained without excerpts.
_LEX = re.compile(r"""\s+|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"(?:\\[\s\S]|[^"\\\n])*(?:"|(?=\n)|\Z)|'(?:\\[\s\S]|[^'\\\n])*(?:'|(?=\n)|\Z)|`(?:\\[\s\S]|[^`\\])*(?:`|\Z)|[\w$]+|\.\.\.|\?\.|.""", re.S)
_REGEX = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/[A-Za-z]*")
_REGEX_PREFIX = {"=", "(", "[", "{", ":", ",", ";", "!", "return", "case", "=>"}
_CLOSE = {")": "(", "]": "[", "}": "{"}


def _lex(text):
    values, lines, pairs, opened = [], array("I"), {}, []
    line = 1
    pos = 0
    while pos < len(text):
        m = _LEX.match(text, pos)
        value = m[0]
        if value == "/" and (not values or values[-1] in _REGEX_PREFIX):
            literal = _REGEX.match(text, pos)
            if literal:
                m, value = literal, "<regex>"
        pos = m.end()
        number = line
        line += m[0].count("\n")
        if value.isspace() or value.startswith(("//", "/*")):
            continue
        if value[0] in "\"'":
            # Only literal values are compared. Keep them distinct from code tokens.
            value = "'" + value[1:-1] if value[-1] == value[0] and len(value) < 256 else "'"
        elif value[0] == "`":
            value = "<template>"
        i = len(values)
        if value in ("(", "[", "{"):
            opened.append((value, i))
        elif value in _CLOSE and opened and opened[-1][0] == _CLOSE[value]:
            _, left = opened.pop()
            pairs[left], pairs[i] = i, left
        values.append(value)
        lines.append(number)
    return values, lines, pairs


def _parts(values, pairs, left):
    """Direct comma-separated entries of a matched object, binding or call."""
    end = pairs.get(left, left)
    start = left + 1
    i = start
    while i < end:
        if values[i] in ("(", "[", "{") and i < pairs.get(i, i) < end:
            i = pairs[i] + 1
        elif values[i] == ",":
            if start < i:
                yield start, i
            i += 1
            start = i
        else:
            i += 1
    if start < end:
        yield start, end


def _properties(values, pairs, left):
    props = {}
    for start, end in _parts(values, pairs, left):
        key = values[start].removeprefix("'")
        if key in ("...", "["):
            props.clear()  # A later spread or computed property can override earlier literals.
        elif start + 2 < end and values[start + 1] == ":":
            props[key] = (start, start + 2, end)
        else:
            props.pop(key, None)  # Shorthand can override a literal of the same name.
    return props


def _specifier(values, start, end, sep):
    parts = values[start:end]
    if len(parts) == 1 and parts[0].isidentifier():
        return parts[0], parts[0]
    if len(parts) == 3 and parts[1] == sep and parts[2].isidentifier():
        return parts[2], parts[0]
    return None


def _imports(values, pairs):
    bindings, electron_modules = {}, set()
    for i, t in enumerate(values):
        if t not in {"require", "import"} or (i and values[i - 1] in {".", "?."}):
            continue
        names = []
        if values[i + 1:i + 2] == ["("]:
            if values[i + 3:i + 4] != [")"]:
                continue
            module_at = i + 2
            # Dynamic import is module evidence, but its result is a Promise.
            if t == "require" and i >= 3 and values[i - 1] == "=":
                if values[i - 2] == "}" and i - 2 in pairs:
                    left = pairs[i - 2]
                    if left and values[left - 1] in {"const", "let", "var"}:
                        names = [_specifier(values, a, b, ":") for a, b in _parts(values, pairs, left)]
                elif values[i - 3] in {"const", "let", "var"} and values[i - 2].isidentifier():
                    member = "*"
                    if values[i + 4:i + 5] in (["."], ["?."]):
                        member = values[i + 5] if i + 5 < len(values) else ""
                    if member == "*" or member.isidentifier():
                        names = [(values[i - 2], member)]
        elif t == "import" and i + 1 < len(values):
            j = i + 1
            if values[j] == "type":
                continue
            if values[j].startswith("'"):
                module_at = j
            else:
                if values[j].isidentifier():
                    names.append((values[j], "*"))
                    j += 1
                    if values[j:j + 1] == [","]:
                        j += 1
                if values[j:j + 2] == ["*", "as"] and j + 2 < len(values):
                    names.append((values[j + 2], "*"))
                    j += 3
                elif values[j:j + 1] == ["{"] and j in pairs:
                    entries = list(_parts(values, pairs, j))
                    if not names and entries and all(values[a] == "type" for a, _ in entries):
                        continue
                    names += [_specifier(values, a, b, "as") for a, b in entries]
                    j = pairs[j] + 1
                if values[j:j + 1] != ["from"]:
                    continue
                module_at = j + 1
        else:
            continue
        if module_at >= len(values) or not values[module_at].startswith("'"):
            continue
        module = values[module_at][1:]
        family = "other"
        if module in _MODULES:
            family = "electron" if module.startswith("electron") else "crypto"
        if family == "electron":
            electron_modules.add(module)
        for entry in names:
            if entry:
                alias, member = entry
                bindings[alias] = (family, member)
    return bindings, electron_modules


def _role(path, package, bindings, modules, window_used):
    p = PurePosixPath(path)
    if package and package.get("main") == p.as_posix():
        return "main"
    symbols = {name for family, name in bindings.values() if family == "electron"}
    if "contextBridge" in symbols or "preload" in (p.stem.lower(), *p.parts[:-1]):
        return "preload"
    if window_used or symbols & {"BrowserWindow", "ipcMain", "app"} or "electron/main" in modules:
        return "main"
    for role in ("main", "renderer"):
        if role in (p.stem.lower(), *p.parts[:-1]):
            return role
    return "unknown"


def _web_rule(method, algorithm):
    if algorithm == "RSA-OAEP" and method in {"encrypt", "decrypt", "wrapKey", "unwrapKey", "generateKey"}:
        return "electron-rsa-transport"
    if algorithm in {"RSA-PSS", "RSASSA-PKCS1-V1_5", "ECDSA", "ED25519", "ED448"} and method in {"sign", "verify", "generateKey"}:
        return "electron-classical-signature"
    if algorithm in {"ECDH", "X25519", "X448"} and method in {"deriveKey", "deriveBits", "generateKey"}:
        return "electron-classical-kex"
    return None


def _algorithm(values, pairs, left, method):
    args = iter(_parts(values, pairs, left))
    if method in {"wrapKey", "unwrapKey"}:
        for _ in range(3):
            next(args, None)
    arg = next(args, None)
    if not arg:
        return ""
    start, end = arg
    if values[start] == "{" and pairs.get(start) == end - 1:
        name = _properties(values, pairs, start).get("name")
        if not name:
            return ""
        _, start, end = name
    return values[start][1:].upper() if end == start + 1 and values[start].startswith("'") else ""


def _shadow_ranges(values, pairs, names):
    """Conservatively mask simple local rebindings and function parameters."""
    ranges = {}
    braces = []
    for i, t in enumerate(values):
        if t == "{" and i in pairs:
            braces.append(i)
        elif t == "}" and braces and pairs[braces[-1]] == i:
            braces.pop()
        if t in {"const", "let", "var", "class", "function"} and i + 1 < len(values):
            var = i + 1
            if values[var] == "{" and var in pairs:
                loc = pairs[var]
                declared = [_specifier(values, a, b, ":") for a, b in _parts(values, pairs, var)]
                aliases = [e[0] for e in declared if e]
            else:
                loc, aliases = var, [values[var]]
            if (values[loc + 1:loc + 4] == ["=", "require", "("]
                    and loc + 4 < len(values) and values[loc + 4][1:] in _MODULES):
                continue
            start = braces[-1] if braces else 0
            end = pairs[start] if braces else len(values)
        elif t == "(" and i in pairs:
            close = pairs[i]
            body = close + 1
            if values[body:body + 2] == ["=", ">"]:
                body += 2
            if (values[body:body + 1] != ["{"] or body not in pairs
                    or (i and values[i - 1] in {"if", "while", "for", "switch", "with"})):
                continue
            start, end = body, pairs[body]
            aliases = [values[a] for a, _ in _parts(values, pairs, i)]
        else:
            continue
        for alias in aliases:
            if alias in names:
                ranges.setdefault(alias, []).append((start, end))
    # Store sorted start/end events for cheap membership even in large bundles.
    result = {}
    for alias, spans in ranges.items():
        bounds = []
        for start, end in sorted(spans):
            if bounds and start <= bounds[-1]:
                bounds[-1] = max(bounds[-1], end)
            else:
                bounds.extend((start, end))
        result[alias] = bounds
    return result


def _calls(values, lines, pairs, bindings):
    """Enumerate short member paths ending in calls. Longer/dynamic paths stay open."""
    found = set()
    window_used = False
    hidden = _shadow_ranges(values, pairs, set(bindings) | {"window", "self", "globalThis", "crypto", "require"})
    for i, head in enumerate(values):
        if not head.isidentifier() or (i and values[i - 1] in {".", "?."}):
            continue
        props = []
        j = i + 1
        family, symbol = bindings.get(head, ("", ""))
        if head == "require" and values[j:j + 3] in (["(", "'crypto", ")"], ["(", "'node:crypto", ")"]):
            family, symbol = "crypto", "*"
            j += 3
        while len(props) < 4 and j + 1 < len(values) and values[j] in {".", "?."} and values[j + 1].isidentifier():
            props.append(values[j + 1])
            j += 2
        if values[j:j + 1] != ["("] or j not in pairs:
            continue
        if bisect_right(hidden.get(head, ()), i) % 2:
            continue
        path = props if symbol == "*" else [symbol, *props]
        if family == "electron" and path == ["BrowserWindow"] and i and values[i - 1] == "new":
            window_used = True
            arg = next(_parts(values, pairs, j), None)
            if arg and values[arg[0]] == "{" and pairs.get(arg[0]) == arg[1] - 1:
                prefer = _properties(values, pairs, arg[0]).get("webPreferences")
                if prefer:
                    _, start, end = prefer
                    if values[start] == "{" and pairs.get(start) == end - 1:
                        for name, (key, a, b) in _properties(values, pairs, start).items():
                            if name in _PREFS and b == a + 1 and values[a] == _PREFS[name][0]:
                                found.add((_PREFS[name][1], lines[key]))
            continue
        rule = None
        if family == "crypto" and len(path) == 1:
            method = path[0]
            if method in {"publicEncrypt", "privateDecrypt"}:
                rule = "electron-rsa-transport"
            elif method in {"createECDH", "createDiffieHellman"}:
                rule = "electron-classical-kex"
            elif method in {"generateKeyPair", "generateKeyPairSync"}:
                algorithm = _algorithm(values, pairs, j, method)
                if algorithm in {"RSA", "RSA-PSS", "EC"}:
                    rule = "classical-key"
                elif algorithm in {"DH", "X25519", "X448"}:
                    rule = "electron-classical-kex"
                elif algorithm in {"DSA", "ED25519", "ED448"}:
                    rule = "electron-classical-signature"
                elif re.fullmatch(r"ML-(?:KEM-(?:512|768|1024)|DSA-(?:44|65|87))", algorithm):
                    rule = "pq-observed"
            elif method in {"createSign", "createVerify"} and re.fullmatch(r"RSA-SHA(?:1|224|256|384|512)", _algorithm(values, pairs, j, method)):
                rule = "electron-classical-signature"
        else:
            if family == "crypto" and path[:-1] in (["webcrypto", "subtle"], ["subtle"]):
                method = path[-1]
            elif head == "crypto" and not family and len(props) == 2 and props[0] == "subtle":
                method = props[1]
            elif not family and head in {"window", "self", "globalThis"} and len(props) == 3 and props[:2] == ["crypto", "subtle"]:
                method = props[2]
            else:
                continue
            rule = _web_rule(method, _algorithm(values, pairs, j, method))
        if rule:
            found.add((rule, lines[i]))
    return found, window_used


def inspect_source(path: str, text: str, package=None):
    """Return (role or None, sorted (rule id, line) pairs), never raw source."""
    if PurePosixPath(path).suffix.lower() not in _SOURCE or (package is None and "electron" not in text):
        return None, []
    values, lines, pairs = _lex(text)
    bindings, modules = _imports(values, pairs)
    if package is None and not modules:
        return None, []
    hits, window_used = _calls(values, lines, pairs, bindings)
    role = _role(path, package, bindings, modules, window_used)
    return role, sorted(hits, key=lambda x: (x[1], x[0]))


_GENERIC = {"electron-rsa-transport": "rsa-transport", "electron-classical-kex": "classical-kex",
            "electron-classical-signature": "classical-signature", "classical-key": "classical-key",
            "pq-observed": "pq-observed"}


def crypto_observations(text: str):
    """Language-wide Node/WebCrypto evidence, using the same API and token rules."""
    if "crypto" not in text:
        return []
    values, lines, pairs = _lex(text)
    bindings, _ = _imports(values, pairs)
    hits, _ = _calls(values, lines, pairs, bindings)
    return sorted(((_GENERIC[rule], line) for rule, line in hits if rule in _GENERIC),
                  key=lambda x: (x[1], x[0]))
