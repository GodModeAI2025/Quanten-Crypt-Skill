"""Apply a versioned inventory baseline, render results and decide the CI status."""
from collections import defaultdict, deque
import json
from pathlib import Path
import re
import unicodedata

from .inventory import CATALOG

RANK = {"info": 0, "medium": 1, "high": 2}


def load_baseline(path, report):
    path = Path(path)
    if not path.is_file():
        raise ValueError("Die Baseline muss eine reguläre JSON-Datei sein.")
    try:
        baseline = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as err:
        raise ValueError("Baseline konnte nicht als JSON gelesen werden.") from err
    if not isinstance(baseline, dict) or any(baseline.get(k) != report[k] for k in ("schema", "policy", "scope")):
        raise ValueError("Schema, Regelversion oder Scan-Umfang der Baseline passen nicht.")
    coverage = baseline.get("coverage")
    if not isinstance(coverage, dict) or coverage.get("complete") is not True:
        raise ValueError("Für den Vergleich ist eine Baseline mit vollständigem Scan erforderlich.")
    records = baseline.get("findings")
    if not isinstance(records, list):
        raise ValueError("Die Baseline enthält keine Befundliste.")
    index = defaultdict(deque)
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Ungültiger Baseline-Eintrag.")
        rule, path, line, fp = (record.get(k) for k in ("rule", "path", "line", "fingerprint"))
        if (not isinstance(rule, str) or rule not in CATALOG or not isinstance(path, str) or not path
                or not isinstance(fp, str) or not re.fullmatch(r"[a-f0-9]{64}", fp)
                or ("line" not in record or (line is not None and (type(line) is not int or line < 1)))):
            raise ValueError("Ungültiger Baseline-Eintrag. Vergleich abgebrochen.")
        item = dict(CATALOG[rule], rule=rule, path=path, line=line, fingerprint=fp)
        if record.get("process") in ("main", "preload", "renderer", "unknown"):
            item["process"] = record["process"]
        if "locator" in record:
            if not isinstance(record["locator"], str):
                raise ValueError("Ungültiger Plist-Schlüssel in der Baseline.")
            item["locator"] = record["locator"]
        index[(rule, path, fp)].append(item)
    return index


def evaluate(report, baseline, threshold):
    index = load_baseline(baseline, report) if baseline else {}
    report["compared"] = bool(baseline)
    report["absent"] = []
    failed = False
    for hit in report["findings"]:
        matches = index.get((hit["rule"], hit["path"], hit["fingerprint"]))
        if matches:
            matches.popleft()
            hit["status"] = "existing"
        else:
            hit["status"] = "new" if baseline else "observed"
            if threshold and RANK[hit["severity"]] >= RANK[threshold]:
                failed = True
    if not report["coverage"]["complete"]:
        return 2
    report["absent"] = sorted((item for matches in index.values() for item in matches),
                              key=lambda x: (x["path"], x["line"] or 0, x["rule"]))
    return int(failed)


def code_label(value):
    safe = "".join(c if not unicodedata.category(c).startswith("C") and c not in "\u2028\u2029" else ascii(c)[1:-1]
                   for c in value)
    # Character references keep Markdown link syntax and table separators inert.
    return "<code>" + "".join(c if c.isalnum() or c in ". /_-:" else f"&#{ord(c)};" for c in safe) + "</code>"


def location(hit):
    label = hit["path"]
    if hit["line"]:
        label += f":{hit['line']}"
    if hit.get("locator"):
        label += " › " + hit["locator"]
    return code_label(label)


def markdown(report):
    coverage = report["coverage"]
    state = "vollständig im Scan-Umfang" if coverage["complete"] else "unvollständig"
    rows = ["# PQ-Migrationsinventar", "",
            f"{coverage['scanned']} Projektdateien geprüft · {coverage['metadata_only']} Dateien über ihren Namen erfasst · {state}.",
            ""]
    if coverage["languages"]:
        counts = ", ".join(f"{name} ({count})" for name, count in coverage["languages"].items())
        rows.extend(["Geprüfte Quellsprachen · " + counts, ""])
    if "electron" in report:
        labels = {"main": "Hauptprozess", "renderer": "Renderer", "preload": "Preload", "unknown": "Rolle offen"}
        parts = [f"{labels.get(role, role)} ({count})" for role, count in report["electron"]["process_files"].items()]
        rows.extend(["## Electron", "", "Dateien nach statischer Prozesszuordnung · " + (", ".join(parts) or "keine Zuordnung möglich"), ""])
        if any(f["category"] == "Electron-Fensterisolation" for f in report["findings"]):
            rows.extend(["Befunde zur Fensterisolation bewerten die Berechtigungen der Renderer. "
                         "Für Schlüsselaustausch und Signaturen gelten die kryptografischen Befunde.", ""])
    if coverage["skipped"]:
        reasons = {"other": "weitere Dateitypen", "environment": "Umgebungsdateien", "tests": "Tests",
                   "generated": "generierte Dateien", "symlink": "symbolische Links",
                   "native": "native Module und Bytecode", "excluded-directory": "ausgeschlossene Verzeichnisse", "special": "Spezialdateien"}
        rows.extend(["Übersprungene Einträge · " + ", ".join(f"{reasons[k]} ({v})" for k, v in coverage["skipped"].items()), ""])
    if coverage["issues"]:
        rows.extend(["## Offene Prüflücken", ""])
        for issue in coverage["issues"]:
            entry = " · " + code_label(issue["entry"]) if issue.get("entry") else ""
            rows.append(f"- {code_label(issue['path'])} · {issue['reason']}{entry}")
        rows.append("")
    findings = report["findings"]
    if findings:
        rows.extend(["| Fundstelle | Regel | Priorität | Beobachtung | Vergleich |",
                     "|---|---|---|---|---|"])
        states = {"observed": "erfasst", "existing": "bekannt", "new": "neu"}
        ranks = {"info": "Info", "medium": "mittel", "high": "hoch"}
        for hit in findings:
            place = location(hit)
            if hit.get("process"):
                place += " · " + labels[hit["process"]]
            rows.append(f"| {place} | {hit['rule']} | {ranks[hit['severity']]} | {hit['title']} | {states[hit['status']]} |")
        rows.extend(["", "## Nächste Prüfung", ""])
        for rule in sorted({hit["rule"] for hit in findings}):
            rows.append(f"- **{rule}** · {CATALOG[rule]['action']}")
    else:
        rows.append("Im geprüften Umfang hat keine Erkennungsregel angeschlagen.")
    if report["compared"]:
        rows.extend(["", "## Befunde der Baseline", ""])
        if not coverage["complete"]:
            rows.append("Wegen der Prüflücken ist das Verschwinden früherer Befunde offen.")
        elif report["absent"]:
            rows.append("Im aktuellen Scan nicht mehr beobachtet. Die Ursache ist im Diff zu prüfen.")
            rows.append("")
            rows.extend(f"- {location(hit)} · {hit['rule']}" for hit in report["absent"])
        else:
            rows.append("Alle Befunde der Baseline wurden wiedergefunden.")
    return "\n".join(rows)
