"""Read selected transport policy from the actual plist structure, including binary plists."""
import plistlib
from xml.parsers.expat import ExpatError


class PlistIssue(ValueError):
    """The source cannot establish the effective ATS configuration."""


def rule(title, action):
    return {"title": title, "severity": "medium", "category": "Apple-Transport", "action": action}


RULES = {
    "ats-global": rule("Generelle ATS-Ausnahme deklariert", "Zielsystem und verbleibende HTTP-Datenwege prüfen. Eine enger begrenzte Ausnahme vorschlagen."),
    "ats-scoped": rule("ATS-Ausnahme für Web- oder Medieninhalte", "Betroffene Inhalte und Endpunkte mit dem zuständigen App-Team prüfen."),
    "ats-domain-http": rule("ATS gestattet HTTP für eine Ausnahmedomain", "Den tatsächlichen Request und den HTTPS-Support des Dienstes prüfen."),
    "ats-domain-minimum": rule("ATS-Ausnahme erlaubt eine ältere TLS-Version", "Mindestversion und unterstützte Gegenstellen anhand eines App-Tests überprüfen."),
    "xcode-generated-plist": {"title": "Xcode erzeugt die Info.plist für eine Build-Konfiguration",
                              "severity": "info", "category": "Build",
                              "action": "Am vorhandenen App-Bundle die zusammengeführte Info.plist des betreffenden Targets prüfen."},
}
GLOBAL = "NSAllowsArbitraryLoads"
SCOPED = ("NSAllowsArbitraryLoadsForMedia", "NSAllowsArbitraryLoadsInWebContent")
LOCAL = "NSAllowsLocalNetworking"
ROOT = "NSAppTransportSecurity"


def dictionary(item):
    if not isinstance(item, dict):
        raise PlistIssue()
    return item


def boolean(mapping, key):
    value = mapping.get(key, False)
    if type(value) is not bool:
        raise PlistIssue()
    return value


def ats(data):
    """Yield rule and plist key path. Labels target macOS 10.12 or newer."""
    try:
        plist = plistlib.loads(data)
    except (plistlib.InvalidFileException, ExpatError, ValueError, TypeError, OverflowError, RecursionError) as err:
        raise PlistIssue() from err
    config = dictionary(dictionary(plist).get(ROOT, {}))
    # Since macOS 10.12 the mere presence of a finer-grained key overrides
    # NSAllowsArbitraryLoads, even when the value of the finer key is false.
    if boolean(config, GLOBAL) and not any(k in config for k in (*SCOPED, LOCAL)):
        yield "ats-global", ROOT + "." + GLOBAL
    for key in SCOPED:
        if boolean(config, key):
            yield "ats-scoped", ROOT + "." + key
    boolean(config, LOCAL)
    domains = dictionary(config.get("NSExceptionDomains", {}))
    for domain, policy in domains.items():
        if not isinstance(domain, str):
            raise PlistIssue()
        dictionary(policy)
        prefix = ROOT + ".NSExceptionDomains[" + domain + "]."
        for key in ("NSExceptionAllowsInsecureHTTPLoads", "NSTemporaryExceptionAllowsInsecureHTTPLoads",
                    "NSThirdPartyExceptionAllowsInsecureHTTPLoads"):
            if boolean(policy, key):
                yield "ats-domain-http", prefix + key
        for key in ("NSExceptionMinimumTLSVersion", "NSTemporaryExceptionMinimumTLSVersion",
                    "NSThirdPartyExceptionMinimumTLSVersion"):
            version = policy.get(key, "TLSv1.2")
            if version in ("TLSv1.0", "TLSv1.1"):
                yield "ats-domain-minimum", prefix + key
            elif version not in ("TLSv1.2", "TLSv1.3"):
                raise PlistIssue()
