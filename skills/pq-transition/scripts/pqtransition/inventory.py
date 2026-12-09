"""Discover relevant local files and convert rule observations into portable evidence."""
import hashlib
import os
from pathlib import Path
import re
import stat

from . import apple
from .rules import RULES, detect, supports

MAX_BYTES = 1024 * 1024
# Increment with detection, scope or fingerprint changes that invalidate old baselines.
POLICY = "1"
OMIT_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__", "vendor", "target", "dist", "build", "deriveddata", "pods", ".terraform", ".build", ".tox", "site-packages", "sourcepackages", "xcuserdata"}
APPLE_PRODUCTS = (".xcarchive", ".xcassets", ".app", ".framework", ".xcframework", ".dsym")
TEST_DIRS = {"test", "tests", "__tests__", "fixtures", "testdata", "spec"}
KEY_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".p8", ".ppk", ".der", ".crt", ".cer", ".pub", ".mobileprovision", ".provisionprofile", ".keychain", ".keychain-db"}
KEY_FILES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
MATERIAL = "key-container-path"
CATALOG = {**RULES, **apple.RULES, MATERIAL: {
    "title": "Möglicher Schlüssel- oder Zertifikatscontainer",
    "severity": "info", "category": "Inventar",
    "action": "Eigentümer und Zweck anhand der Projektunterlagen klären. Der Dateiname allein belegt weder Inhalt noch Offenlegung.",
}}


def file_kind(path, include_tests):
    name = path.name.lower()
    ext = path.suffix.lower()
    if name.startswith(".env") or name.endswith(".env"):
        return "environment"
    if not include_tests and (name.startswith("test_") or name.endswith(("_test.go", "_test.py"))
                              or ".test." in name or ".spec." in name or path.name.endswith("Tests.swift")):
        return "tests"
    if name in KEY_FILES or ext in KEY_SUFFIXES:
        return "metadata"
    if name.endswith((".min.js", ".min.mjs")):
        return "generated"
    if name == "project.pbxproj" or ext == ".xcconfig":
        return "xcode"
    if re.fullmatch(r"(?:.*[-_.])?info(?:[-_.].*)?\.plist", name):
        return "plist"
    if supports(path.as_posix()):
        return "text"
    return "other"


def finding(rule, path, line, anchor):
    # No excerpts in reports. Normalize indentation and line position so a moved
    # statement can still match within a file. Identical anchors are counted.
    digest = hashlib.sha256()
    for part in (rule, path, anchor.strip()):
        digest.update(part.encode("utf-8", "surrogatepass"))
        digest.update(b"\0")
    return dict(CATALOG[rule], rule=rule, path=path, line=line, fingerprint=digest.hexdigest())


def directories(root, on_error):
    if hasattr(os, "fwalk"):
        yield from os.fwalk(root, follow_symlinks=False, onerror=on_error)
    else:
        for directory, names, files in os.walk(root, followlinks=False, onerror=on_error):
            yield directory, names, files, None


def read_bytes(entry, directory_fd, original):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(entry, flags, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as stream:
        actual = os.fstat(fd)
        if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(original, actual):
            raise OSError("entry changed")
        if actual.st_size > MAX_BYTES:
            raise OverflowError()
        data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise OverflowError()
    return data


def inspect_data(path, kind, data):
    if kind == "plist":
        return [dict(finding(rule, path, None, key), locator=key) for rule, key in apple.ats(data)]
    contents = data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    if "\x00" in contents:
        raise ValueError("binary")
    lines = contents.split("\n")
    if kind == "xcode":
        return [finding("xcode-generated-plist", path, line, value)
                for line, value in enumerate(lines, 1)
                if re.match(r'^\s*GENERATE_INFOPLIST_FILE\s*=\s*YES\s*(?:;|//|$)', value)]
    return [finding(rule, path, line, lines[line - 1]) for rule, line in detect(path, contents)]


def scan(root, include_tests=False):
    root = Path(root).absolute()
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Als Scan-Ziel ein vorhandenes Verzeichnis angeben.")
    findings = []
    issues = []
    skipped = {}
    scanned = metadata_only = 0

    def skip(reason):
        skipped[reason] = skipped.get(reason, 0) + 1

    def walk_error(exc):
        path = Path(exc.filename) if exc.filename else root
        # Some fwalk errors only identify the child name.
        label = os.path.relpath(path, root) if path.is_absolute() else str(path)
        issues.append({"path": label, "reason": "Verzeichnis nicht vollständig lesbar"})

    for directory, subdirs, names, dfd in directories(root, walk_error):
        base = Path(directory)
        keep = []
        for name in sorted(subdirs):
            if (base / name).is_symlink():
                skip("symlink")
            elif name.lower() in OMIT_DIRS or name.lower().endswith(APPLE_PRODUCTS):
                skip("excluded-directory")
            elif not include_tests and (name.lower() in TEST_DIRS or name.endswith("Tests")):
                skip("tests")
            else:
                keep.append(name)
        subdirs[:] = keep
        for name in sorted(names):
            local = base / name
            path = local.relative_to(root).as_posix()
            kind = file_kind(local, include_tests)
            if kind not in {"metadata", "text", "plist", "xcode"}:
                skip(kind)
                continue
            entry = name if dfd is not None else local
            try:
                entry_stat = os.stat(entry, dir_fd=dfd, follow_symlinks=False)
                if not stat.S_ISREG(entry_stat.st_mode):
                    skip("symlink" if stat.S_ISLNK(entry_stat.st_mode) else "special")
                    continue
                if kind == "metadata":
                    findings.append(finding(MATERIAL, path, None, ""))
                    metadata_only += 1
                    continue
                observations = inspect_data(path, kind, read_bytes(entry, dfd, entry_stat))
                findings.extend(observations)
                scanned += 1
            except OverflowError:
                issues.append({"path": path, "reason": "Über 1 MiB"})
            except apple.PlistIssue:
                issues.append({"path": path, "reason": "Info.plist ist ungültig oder enthält nicht aufgelöste ATS-Werte"})
            except (UnicodeError, ValueError):
                issues.append({"path": path, "reason": "Binärdaten oder ungültiger UTF-8-Quelltext"})
            except (SyntaxError, RecursionError):
                issues.append({"path": path, "reason": "Quelltext oder Paketmanifest konnte nicht geparst werden"})
            except OSError:
                issues.append({"path": path, "reason": "Datei nicht lesbar oder während des Lesens ausgetauscht"})
    if not scanned and not metadata_only:
        issues.append({"path": ".", "reason": "Keine auswertbaren Dateien im gewählten Umfang"})
    coverage = dict(complete=not issues, scanned=scanned, metadata_only=metadata_only,
                    skipped=dict(sorted(skipped.items())), issues=sorted(issues, key=lambda x: x["path"]))
    findings.sort(key=lambda f: (f["path"], f["line"] or 0, f["rule"], f.get("locator", "")))
    return {"schema": "pq-transition/inventory-v1", "policy": POLICY,
            "scope": {"include_tests": include_tests}, "coverage": coverage, "findings": findings}
