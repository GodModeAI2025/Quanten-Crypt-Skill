"""Verify the key exchange of one authenticated TLS 1.3 connection."""

import ipaddress
import os
import platform
import re
import subprocess
import sys
from typing import Optional


_OFFERS = {"default": None, "hybrid": "X25519MLKEM768", "classical": "X25519:P-256"}
# IANA TLS Supported Groups, RFC 10024. Unknown provider names stay unclassified.
_HYBRID = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
_CLASSICAL = {
    "X25519", "X448", "x25519", "x448", "secp256r1", "prime256v1", "P-256",
    "secp384r1", "P-384", "secp521r1", "P-521", "ffdhe2048", "ffdhe3072",
    "ffdhe4096", "ffdhe6144", "ffdhe8192", "DH",
}
_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
_VERSION = re.compile(rb"^OpenSSL ([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(?:\s|$)")


def _candidate_paths():
    if "PQ_OPENSSL" in os.environ:
        yield os.environ["PQ_OPENSSL"]
        return
    executable = "openssl.exe" if os.name == "nt" else "openssl"
    for directory in os.get_exec_path():
        if os.path.isabs(directory):
            yield os.path.join(directory, executable)
    if sys.platform == "darwin":
        prefixes = ("/opt/homebrew", "/usr/local")
        if platform.machine() == "x86_64":
            prefixes = tuple(reversed(prefixes))
        for prefix in prefixes:
            for directory in ("bin", "opt/openssl/bin", "opt/openssl@3/bin", "opt/openssl@4/bin"):
                yield os.path.join(prefix, directory, executable)
        yield "/opt/local/bin/openssl"


def find_openssl() -> tuple[str, str]:
    """Resolve a stable OpenSSL >= 3.5 executable and its reported CLI version."""
    seen = set()
    for path in _candidate_paths():
        if not os.path.isabs(path) or not os.path.isfile(path) or not os.access(path, os.X_OK):
            continue
        path = os.path.realpath(path)
        if path in seen:
            continue
        seen.add(path)
        try:
            process = subprocess.run([path, "version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            continue
        match = _VERSION.match(process.stdout)
        if process.returncode == 0 and match and tuple(map(int, match.groups())) >= (3, 5, 0):
            return path, "OpenSSL " + ".".join(part.decode("ascii") for part in match.groups())
    if "PQ_OPENSSL" in os.environ:
        raise ValueError("PQ_OPENSSL muss den absoluten Pfad zu einem ausführbaren OpenSSL ab 3.5 enthalten.")
    raise ValueError("Kein OpenSSL ab 3.5 gefunden. Den absoluten Pfad über PQ_OPENSSL angeben.")


def _endpoint(host: str, port: int):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Der Port muss zwischen 1 und 65535 liegen.")
    if not isinstance(host, str) or not host or len(host) > 254 or "%" in host:
        raise ValueError("Als Ziel einen DNS-Namen oder eine IP-Adresse angeben.")
    if host.startswith("[") and host.endswith("]") and ":" in host:
        host = host[1:-1]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        name = host[:-1] if host.endswith(".") else host
        if (len(name) > 253 or not all(_LABEL.fullmatch(label) for label in name.split("."))
                or re.fullmatch(r"[0-9.]+", name)):
            raise ValueError("Der DNS-Name ist ungültig. Internationale Namen als Punycode angeben.")
        return name, f"{name}:{port}", ["-servername", name, "-verify_hostname", name]
    value = str(address)
    target = f"[{value}]:{port}" if address.version == 6 else f"{value}:{port}"
    return value, target, ["-noservername", "-verify_ip", value]


def _observed_group(diagnostics: bytes) -> Optional[str]:
    # -brief writes its own summary to stderr. Application data goes to stdout.
    lines = [line.decode("ascii", "replace") for line in diagnostics.splitlines()]
    protocols = [line for line in lines if line.startswith("Protocol version:")]
    verification = [line for line in lines if line.startswith(("Verification:", "Verification error:"))]
    if (lines.count("CONNECTION ESTABLISHED") != 1 or protocols != ["Protocol version: TLSv1.3"]
            or verification != ["Verification: OK"]
            or not any(line.startswith("Peer certificate: ") for line in lines)):
        return None
    fields = [line.partition(": ")[2] for line in lines
              if line.startswith(("Negotiated TLS1.3 group: ", "Peer Temp Key: "))]
    if len(fields) != 1:
        return None
    # OpenSSL's classical temporary-key display may include an EC type and a bit size.
    if fields[0] in _HYBRID:
        return fields[0]
    match = re.fullmatch(r"(?:ECDH, )?([A-Za-z0-9-]+)(?:, [0-9]+ bits)?", fields[0])
    return match.group(1) if match and match.group(1) in _CLASSICAL else None


def check(host: str, port: int = 443, profile: str = "default") -> tuple[int, dict]:
    """Return profile success (0), observed classical default (1), or inconclusive (2)."""
    if not isinstance(profile, str) or profile not in _OFFERS:
        return 2, {"message": "Als TLS-Profil default, hybrid oder classical angeben."}
    result = {"profile": profile, "status": "inconclusive"}

    def finish(code, message):
        if "openssl_version" in result:
            message += f" ({result['openssl_version']}, Profil {profile})"
        return code, dict(result, message=message)

    try:
        name, target, identity = _endpoint(host, port)
    except ValueError as error:
        return finish(2, str(error))
    result.update(host=name, port=port)
    try:
        executable, version = find_openssl()
    except ValueError as error:
        return finish(2, str(error))
    result.update(openssl_path=executable, openssl_version=version)
    command = [executable, "s_client", "-connect", target, "-tls1_3", "-brief",
               "-no_ign_eof", "-verify_return_error", "-nameopt", "RFC2253", *identity]
    if _OFFERS[profile]:
        command.extend(["-groups", _OFFERS[profile]])
    environment = dict(os.environ, LC_ALL="C")
    environment.pop("SSLKEYLOGFILE", None)
    try:
        process = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.PIPE, timeout=10, env=environment)
    except subprocess.TimeoutExpired:
        return finish(2, "OpenSSL hat die TLS-Prüfung innerhalb von zehn Sekunden nicht beendet.")
    except OSError:
        return finish(2, "OpenSSL konnte nicht gestartet werden. Ein lokales OpenSSL ab 3.5 verwenden.")
    if process.returncode:
        if b"certificate verify failed" in process.stderr or b"verify error" in process.stderr:
            return finish(2, "Die Zertifikatsprüfung ist fehlgeschlagen. Namen und Vertrauenskette prüfen.")
        return finish(2, "Der TLS-Handshake ist fehlgeschlagen. Ziel, Gruppenangebot und lokale OpenSSL-Version prüfen.")
    group = _observed_group(process.stderr)
    if group is None:
        return finish(2, "OpenSSL hat keinen auswertbaren Nachweis für TLS 1.3, Zertifikat und bekannte Gruppe geliefert.")
    if ((profile == "hybrid" and group != _OFFERS["hybrid"])
            or (profile == "classical" and group not in {"X25519", "x25519", "P-256", "prime256v1", "secp256r1"})):
        return finish(2, "Die gemeldete Gruppe passt nicht zum eingeschränkten Angebot des Clients.")
    result.update(group=group, protocol="TLSv1.3")
    if group in _HYBRID:
        result.update(status="hybrid")
        return finish(0, f"Authentifizierte TLS-1.3-Verbindung mit hybridem Schlüsselaustausch ({group}).")
    result.update(status="classical")
    if profile == "classical":
        return finish(0, f"Kompatibilität bestätigt. Die Verbindung mit klassischem Client-Angebot verwendet {group}.")
    return finish(1, f"Diese TLS-1.3-Verbindung hat mit den lokalen Standardgruppen {group} klassisch ausgehandelt.")
