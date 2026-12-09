"""Discover relevant local files and convert rule observations into portable evidence."""
import hashlib
import os
from collections import Counter
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
import re
import stat

from . import apple, asar, electron
from .rules import RULES, detect, supports

MAX_BYTES = 1024 * 1024
# Increment with detection, scope or fingerprint changes that invalidate old baselines.
POLICY = "2"
ARCHIVE_BUDGET = 64 * 1024 * 1024
LANGUAGES = {
    extension: name for name, extensions in {
        "C/C++": ".c .cc .cpp .h .hpp", "C#": ".cs", "Go": ".go", "Java": ".java",
        "JavaScript": ".js .cjs .mjs .jsx", "Kotlin": ".kt .kts", "Objective-C/C++": ".m .mm",
        "PHP": ".php .phtml .php3 .php4 .php5 .php7 .php8 .inc", "Python": ".py", "Ruby": ".rb",
        "Rust": ".rs", "Swift": ".swift", "TypeScript": ".ts .tsx .mts .cts",
    }.items() for extension in extensions.split()
}
OMIT_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__", "vendor", "target", "dist", "build", "deriveddata", "pods", ".terraform", ".build", ".tox", "site-packages", "sourcepackages", "xcuserdata"}
APPLE_PRODUCTS = (".xcarchive", ".xcassets", ".app", ".framework", ".xcframework", ".dsym")
TEST_DIRS = {"test", "tests", "__tests__", "fixtures", "testdata", "spec"}
KEY_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".p8", ".ppk", ".der", ".crt", ".cer", ".pub", ".mobileprovision", ".provisionprofile", ".keychain", ".keychain-db"}
KEY_FILES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
MATERIAL = "key-container-path"
CATALOG = {**RULES, **apple.RULES, **electron.RULES, MATERIAL: {
    "title": "Möglicher Schlüssel- oder Zertifikatscontainer",
    "severity": "info", "category": "Inventar",
    "action": "Eigentümer und Zweck anhand der Projektunterlagen klären. Der Dateiname allein belegt weder Inhalt noch Offenlegung.",
}}


def file_kind(path, include_tests):
    name = path.name.lower()
    ext = path.suffix.lower()
    if ext in {".node", ".wasm", ".dll", ".dylib", ".so", ".jsc", ".exe"}:
        return "native"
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


@contextmanager
def open_regular(entry, directory_fd=None):
    original = os.stat(entry, dir_fd=directory_fd, follow_symlinks=False)
    if not stat.S_ISREG(original.st_mode):
        raise OSError("regular file required")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(entry, flags, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as stream:
        actual = os.fstat(fd)
        if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(original, actual):
            raise OSError("entry changed")
        yield stream


def read_bytes(entry, directory_fd=None):
    with open_regular(entry, directory_fd) as stream:
        if os.fstat(stream.fileno()).st_size > MAX_BYTES:
            raise OverflowError()
        data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise OverflowError()
        return data


def excluded_dir(name, include_tests, packaged):
    low = name.lower()
    if low in OMIT_DIRS and not (packaged and low in {"dist", "build", "target"}):
        return "excluded-directory"
    if low.endswith(APPLE_PRODUCTS):
        return "excluded-directory"
    if not include_tests and (low in TEST_DIRS or name.endswith("Tests")):
        return "tests"
    return None


class Inventory:
    """Shared observation and coverage policy for filesystem and archive inputs."""

    def __init__(self, include_tests):
        self.include_tests = include_tests
        self.findings = []
        self.issues = []
        self.skipped = Counter()
        self.processes = Counter()
        self.languages = Counter()
        self.manifests = []
        self.packages = {}
        self.scanned = self.metadata = 0
        self.main_owners = {}
        self.declared_entries = set()
        self.alternatives = {}
        self.main_directories = set()
        self.pending_mains = {}
        self.distribution_manifest = False

    def issue(self, path, reason):
        self.issues.append({"path": path, "reason": reason})

    def source(self, path, local, kind, data, packaged):
        if kind == "plist":
            return [dict(finding(rule, path, None, key), locator=key) for rule, key in apple.ats(data)]
        text = data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
        if "\x00" in text:
            raise ValueError("binary")
        lines = text.split("\n")
        if kind == "xcode":
            return [finding("xcode-generated-plist", path, line, value)
                    for line, value in enumerate(lines, 1)
                    if re.match(r'^\s*GENERATE_INFOPLIST_FILE\s*=\s*YES\s*(?:;|//|$)', value)]
        relative = PurePosixPath(local)
        if relative.name == "package.json":
            directory = relative.parent
            forced = packaged and local == "package.json"
            package = electron.manifest(text, packaged=forced)
            self.packages[directory] = package
            if package is not None:
                self.manifests.append(path)
                self.distribution_manifest |= forced
                main = package["main"]
                self.pending_mains[path] = main
                if main:
                    entry = directory / main
                    self.declared_entries.add(entry)
                    candidates = [entry]
                    if not entry.suffix:
                        candidates.extend((entry.with_suffix(".js"), entry / "index.js"))
                        self.alternatives[path] = [p.as_posix() for p in candidates]
                    for candidate in candidates:
                        self.main_owners.setdefault(candidate.as_posix(), set()).add(path)
                        self.main_directories.update(candidate.parents)
        directory = next((p for p in relative.parents if p in self.packages), None)
        pkg_path = relative.relative_to(directory).as_posix() if directory is not None else local
        package = self.packages.get(directory)
        if local in self.main_owners and package is None:
            package = {}  # A declared entry can live across a nested package boundary.
        source_name = local
        if local in self.main_owners and not relative.suffix:
            # Node also accepts an explicit extensionless JavaScript file.
            pkg_path += ".js"
            source_name += ".js"
        role, extra = electron.inspect_source(pkg_path, text, package)
        hits = set(detect(source_name, text, js_crypto=role is None))
        if local in self.main_owners and role:
            role = "main"
            for owner in self.main_owners[local]:
                self.pending_mains.pop(owner, None)
                for other in self.alternatives.pop(owner, ()):
                    if other != local:
                        self.main_owners[other].discard(owner)
                        if not self.main_owners[other]:
                            del self.main_owners[other]
        if role:
            self.processes[role] += 1
        for rule, line in extra:
            # The contextual detector can identify the same primitive more precisely.
            base = rule.removeprefix("electron-")
            hits.discard((base, line))
            hits.add((rule, line))
        results = [finding(rule, path, line, ((role + "\0") if role else "") + lines[line - 1].strip())
                   for rule, line in sorted(hits)]
        if role:
            for hit in results:
                hit["process"] = role
        return results

    def observe(self, path, local, kind, read, packaged):
        if kind == "metadata":
            self.findings.append(finding(MATERIAL, path, None, ""))
            self.metadata += 1
            return
        try:
            self.findings.extend(self.source(path, local, kind, read(), packaged))
            self.scanned += 1
            language = LANGUAGES.get(PurePosixPath(local).suffix.lower())
            if not PurePosixPath(local).suffix and local in self.main_owners:
                language = "JavaScript"
            if language:
                self.languages[language] += 1
        except OverflowError:
            self.issue(path, "Über 1 MiB")
        except apple.PlistIssue:
            self.issue(path, "Info.plist ist ungültig oder enthält nicht aufgelöste ATS-Werte")
        except (UnicodeError, ValueError):
            self.issue(path, "Ungültige Kodierung oder Struktur der Projektdatei")
        except (SyntaxError, RecursionError):
            self.issue(path, "Quelltext oder Paketmanifest konnte nicht geparst werden")
        except OSError:
            self.issue(path, "Datei nicht lesbar oder während des Lesens ausgetauscht")

    def report(self, target):
        if not self.scanned and not self.metadata:
            self.issue(".", "Keine auswertbaren Dateien im gewählten Umfang")
        if target in {"electron-app", "asar"} and not self.distribution_manifest:
            self.issue(".", "Einstiegspunkt der Electron-Distribution konnte nicht vollständig ausgewertet werden")
        for manifest, main in self.pending_mains.items():
            reason = ("Electron-Einstieg wurde nicht als JavaScript oder TypeScript ausgewertet. "
                      "Build-Ausgabe und Paketpfad prüfen." if main else
                      "Electron-Einstieg ist kein gültiger relativer Paketpfad.")
            self.issues.append({"path": manifest, "reason": reason, "entry": main})
        coverage = dict(complete=not self.issues, scanned=self.scanned, metadata_only=self.metadata,
                        languages=dict(sorted(self.languages.items())),
                        skipped=dict(sorted(self.skipped.items())), issues=sorted(self.issues, key=lambda x: x["path"]))
        self.findings.sort(key=lambda f: (f["path"], f["line"] or 0, f["rule"], f.get("locator", "")))
        report = {"schema": "pq-transition/inventory-v1", "policy": POLICY,
                  "scope": {"include_tests": self.include_tests, "target": target},
                  "coverage": coverage, "findings": self.findings}
        if self.manifests or self.processes or target in {"electron-app", "asar"}:
            report["electron"] = {"manifests": sorted(self.manifests), "process_files": dict(sorted(self.processes.items()))}
        return report


INSPECTED = {"metadata", "text", "plist", "xcode"}


def scan_tree(root, inventory, prefix="", packaged=False):
    def on_error(exc):
        path = Path(exc.filename) if exc.filename else root
        label = os.path.relpath(path, root) if path.is_absolute() else str(path)
        inventory.issue(prefix + label, "Verzeichnis nicht vollständig lesbar")

    for directory, subdirs, names, dfd in directories(root, on_error):
        base = Path(directory)
        current = PurePosixPath(base.relative_to(root).as_posix())
        # A source project may name its runnable entry under dist or build.
        # Descend exclusively along that path and keep generated siblings out.
        restricted = not packaged and any(p.lower() in {"dist", "build"} for p in current.parts)
        # Resolve the closest package boundary before its source files and descendants.
        for name in sorted(names, key=lambda n: (n != "package.json", n)):
            local = (base / name).relative_to(root)
            path = prefix + local.as_posix()
            declared = local.as_posix() in inventory.main_owners
            if restricted and not declared:
                inventory.skipped["generated"] += 1
                continue
            kind = file_kind(local, inventory.include_tests)
            if declared and (kind == "generated" or (kind == "other" and not local.suffix)):
                kind = "text"
            if kind not in INSPECTED:
                inventory.skipped[kind] += 1
                if declared:
                    inventory.issue(path, "Dateityp des Electron-Einstiegs liegt außerhalb des Scanumfangs")
                continue
            entry = name if dfd is not None else base / name
            try:
                mode = os.stat(entry, dir_fd=dfd, follow_symlinks=False).st_mode
            except OSError:
                inventory.issue(path, "Datei nicht lesbar")
                continue
            if not stat.S_ISREG(mode):
                inventory.skipped["symlink" if stat.S_ISLNK(mode) else "special"] += 1
                if declared:
                    inventory.issue(path, "Electron-Einstieg ist verlinkt oder keine reguläre Datei")
                continue
            inventory.observe(path, local.as_posix(), kind, lambda: read_bytes(entry, dfd), packaged)
        keep = []
        for name in sorted(subdirs):
            candidate = current / name
            reason = excluded_dir(name, inventory.include_tests, packaged)
            if (base / name).is_symlink():
                reason = "symlink"
                if candidate in inventory.declared_entries:
                    inventory.issue(prefix + candidate.as_posix(), "Deklarierter Electron-Einstieg ist ein verlinktes Verzeichnis")
            elif restricted and candidate not in inventory.main_directories:
                reason = "excluded-directory"
            elif name.lower() in {"dist", "build"} and candidate in inventory.main_directories:
                reason = None
            if reason:
                inventory.skipped[reason] += 1
            else:
                keep.append(name)
        subdirs[:] = keep


def scan_archive(path, inventory, prefix):
    remaining = ARCHIVE_BUDGET
    try:
        with open_regular(path) as stream:
            archive = asar.Archive(stream)
            entries = sorted(archive.entries, key=lambda e: (e.path.count("/"), PurePosixPath(e.path).name != "package.json", e.path))
            for entry in entries:
                local = PurePosixPath(entry.path)
                label = prefix + "!/" + entry.path
                reason = next((r for name in local.parts[:-1]
                               if (r := excluded_dir(name, inventory.include_tests, True))), None)
                kind = file_kind(local, inventory.include_tests)
                if entry.path in inventory.main_owners and (kind == "generated" or (kind == "other" and not local.suffix)):
                    kind = "text"
                if reason or kind not in INSPECTED:
                    inventory.skipped[reason or kind] += 1
                elif entry.kind != "file":
                    inventory.issue(label, "ASAR-Eintrag ist extern abgelegt oder verlinkt")
                elif kind == "metadata":
                    inventory.observe(label, entry.path, kind, None, True)
                elif entry.size > MAX_BYTES:
                    inventory.issue(label, "Über 1 MiB")
                elif entry.size > remaining:
                    inventory.issue(prefix, "Lesebudget für Archiv-Inhalte von 64 MiB erreicht")
                    break
                else:
                    remaining -= entry.size
                    inventory.observe(label, entry.path, kind, lambda: archive.read(entry, limit=MAX_BYTES), True)
    except (OSError, asar.ArchiveError):
        inventory.issue(prefix, "ASAR-Archiv unlesbar, fehlerhaft oder außerhalb der unterstützten Grenzen")


def scan(root, include_tests=False):
    root = Path(root).absolute()
    if root.is_symlink() or not root.exists():
        raise ValueError("Ein vorhandenes Projektverzeichnis, App-Bundle oder ASAR-Archiv angeben.")
    inventory = Inventory(include_tests)
    if root.is_file() and root.suffix.lower() == ".asar":
        scan_archive(root, inventory, root.name)
        return inventory.report("asar")
    if not root.is_dir():
        kind = file_kind(root, include_tests)
        if not root.is_file() or kind not in INSPECTED:
            raise ValueError("Eine unterstützte Quelldatei, ein Projekt, ein App-Bundle oder ein ASAR-Archiv angeben.")
        inventory.observe(root.name, root.name, kind, lambda: read_bytes(root), False)
        return inventory.report("file")
    if root.suffix.lower() == ".app":
        contents = root / "Contents"
        resources = contents / "Resources"
        if contents.is_symlink() or resources.is_symlink():
            inventory.issue(".", "Bundle verweist auf ein verlinktes Inhaltsverzeichnis")
            return inventory.report("macos-app")
        archive = resources / "app.asar"
        unpacked = resources / "app"
        frameworks = contents / "Frameworks"
        framework = not frameworks.is_symlink() and (frameworks / "Electron Framework.framework").exists()
        loose_manifest = unpacked / "package.json"
        loose = (not unpacked.is_symlink() and unpacked.is_dir()
                 and (framework or loose_manifest.is_file() or loose_manifest.is_symlink()))
        if archive.exists() or archive.is_symlink() or loose or unpacked.is_symlink():
            plist = contents / "Info.plist"
            if plist.exists() or plist.is_symlink():
                inventory.observe("Contents/Info.plist", "Info.plist", "plist", lambda: read_bytes(plist), True)
            if archive.exists() or archive.is_symlink():
                scan_archive(archive, inventory, "Contents/Resources/app.asar")
            elif unpacked.is_dir() and not unpacked.is_symlink():
                scan_tree(unpacked, inventory, "Contents/Resources/app/", packaged=True)
            else:
                inventory.issue("Contents/Resources/app", "Anwendungsverzeichnis unlesbar oder verlinkt")
            return inventory.report("electron-app")
        if framework:
            inventory.issue("Contents/Resources", "Electron-Laufzeit gefunden, Anwendungspaket fehlt")
            return inventory.report("electron-app")
    scan_tree(root, inventory)
    return inventory.report("macos-app" if root.suffix.lower() == ".app" else "project")
