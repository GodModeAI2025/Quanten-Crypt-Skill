#!/usr/bin/env python3
"""Command-line entry point for the pq-transition skill."""
import argparse
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True


def main():
    parser = argparse.ArgumentParser(description="Lokales PQ-Migrationsinventar und TLS-Nachweis")
    commands = parser.add_subparsers(dest="command", required=True)
    scanner = commands.add_parser("scan", help="Quellbaum inventarisieren")
    scanner.add_argument("root", type=Path, help="Projektverzeichnis, Quelldatei, macOS-.app oder ASAR-Archiv")
    scanner.add_argument("--format", choices=("markdown", "json"), default="markdown")
    scanner.add_argument("--baseline", type=Path, help="JSON-Inventar desselben Projekts und Prüfumfangs")
    scanner.add_argument("--fail-on", choices=("medium", "high"), help="CI-Schwelle, mit Baseline nur für neue Befunde")
    scanner.add_argument("--include-tests", action="store_true", help="Testverzeichnisse und Testdateien mitprüfen")
    probe = commands.add_parser("tls", help="Einen TLS-1.3-Handshake an einem angegebenen Endpunkt prüfen")
    probe.add_argument("host", help="DNS-Name oder IP-Adresse")
    probe.add_argument("--port", type=int, default=443)
    probe.add_argument("--profile", choices=("default", "hybrid", "classical"), default="default")
    probe.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args()
    if args.command == "tls":
        from pqtransition.tls import check
        status, evidence = check(args.host, args.port, args.profile)
        print(json.dumps(evidence, ensure_ascii=True, indent=2) if args.format == "json" else evidence["message"])
        return status

    from pqtransition.inventory import scan
    from pqtransition.report import evaluate, markdown
    try:
        report = scan(args.root, args.include_tests)
        status = evaluate(report, args.baseline, args.fail_on)
    except ValueError as err:
        print(str(err), file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=True, indent=2) if args.format == "json" else markdown(report))
    return status


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(1)
