# PQ Transition

Ein deutschsprachiger Agenten-Skill für Codex und Claude Code. Er untersucht die Kryptografie eines Projekts und legt konkrete Umbauten zur Entscheidung vor. **Jeder Projektumbau braucht die ausdrückliche Freigabe der zuvor vorgestellten Vorschläge.**

> Prüfe dieses Mac-Projekt. Wo vereinbaren wir Schlüssel, womit signieren wir und welche Clients müssen alte Daten noch lesen können? Mach mir Vorschläge.

Der erste Durchlauf liest das Projekt und antwortet im Chat. Jeder Vorschlag benennt Fundstelle, betroffene Dateien, Änderung, Auswirkungen, Test und Rücknahmeweg. Mit „Nur Vorschlag 2 umsetzen und lokal testen“ gibst du diesen Umfang frei. Bei einer wesentlichen Änderung des Plans fragt der Skill erneut. Die gebündelten Kommandozeilenwerkzeuge führen Inventar und Verbindungsprüfung durch. Projektänderungen setzt der Agent nach der Auswahl um.

[Projektseite](https://godmodeai2025.github.io/Quanten-Crypt-Skill/) · [Skill-ZIP herunterladen](https://godmodeai2025.github.io/Quanten-Crypt-Skill/pq-transition-skill.zip) · [Quellcode auf GitHub](https://github.com/GodModeAI2025/Quanten-Crypt-Skill)

## Auf dem Mac starten

- **Codex.** Lege den Ordner `skills/pq-transition` mit seiner `SKILL.md` unter `.agents/skills/` im gewünschten Projekt oder unter `~/.agents/skills/` für deinen Benutzer ab. Im separaten Skill-ZIP ist dieser Ordner bereits die oberste Ebene. Aufruf im Chat etwa mit `$pq-transition Prüfe dieses Projekt und schlage die nächsten Änderungen vor.` [Codex-Skills](https://developers.openai.com/codex/skills/)
- **Claude Code.** Füge den GitHub-Marketplace mit `/plugin marketplace add GodModeAI2025/Quanten-Crypt-Skill` hinzu und installiere `/plugin install pq-transition@pq-transition-local`. Für eine lokale Projektkopie funktioniert `/plugin marketplace add /absoluter/pfad/pq-transition`. Alternativ lässt sich der Skill-Ordner in `.claude/skills/` eines Projekts ablegen. [Claude-Code-Marketplaces](https://code.claude.com/docs/en/plugins/create-marketplace)
- **Terminal.** Der Scanner läuft mit Python ab 3.9 und dessen Standardbibliothek. Er braucht weder eine Agenteninstallation noch OpenSSL. Aus dem entpackten Projektordner lässt sich das mitgelieferte Beispiel sofort prüfen.

```sh
python3 skills/pq-transition/scripts/pq.py scan examples/openssl-service/before
```

Der Befund `classical-groups` verweist auf die Gruppenliste in `tls.cnf`. Im [Vorher-/Nachher-Beispiel](examples/openssl-service/README.md) ergänzt der Dienst eine Hybridgruppe und behält die Kompatibilität zu einem klassischen Client. Die [macOS-Abnahme mit CryptoKit](skills/pq-transition/assets/macos/verify-signatures.swift) zeigt den Leserwechsel für P-256 und ML-DSA-65 mit flüchtigen Testschlüsseln. Auf macOS 26 oder neuer und mit passendem SDK lässt sie sich direkt ausführen.

```sh
xcrun swift skills/pq-transition/assets/macos/verify-signatures.swift
```

## Inventar und CI

```sh
PQ=skills/pq-transition/scripts/pq.py
python3 "$PQ" scan "/Pfad/Mein Projekt"
python3 "$PQ" scan "/Pfad/Mein Projekt" --include-tests --format json
python3 "$PQ" scan "/Pfad/Mein Projekt/src/Export.php"
python3 "$PQ" scan "/Pfad/Archiv.app" --format json
```

Ein vorhandenes JSON-Inventar desselben Projekts kann als Baseline dienen. Dieses Beispiel legt die Baseline im temporären Verzeichnis des Systems ab.

```sh
BASELINE=$(mktemp)
python3 "$PQ" scan examples/openssl-service/before --format json > "$BASELINE"
python3 "$PQ" scan examples/openssl-service/after --baseline "$BASELINE" --fail-on medium
```

| Scan-Exitcode | Bedeutung |
|---|---|
| 0 | Scan im gewählten Umfang abgeschlossen. Mit Schwelle hat kein relevanter Befund sie erreicht. |
| 1 | Mindestens ein Befund erreicht die Schwelle. Mit Baseline zählen neu beobachtete Befunde. |
| 2 | Ungültige Eingabe, inkompatible Baseline oder unvollständiges Inventar. Prüflücken stehen im Bericht. |

**Abdeckung.** Ausgewählte Regeln untersuchen Swift, Objective-C, C/C++, Python, Go, PHP, Ruby, Java/Kotlin, JavaScript/TypeScript, C# und Rust sowie Transportkonfigurationen und Paketmanifeste. Python-Aufrufe werden über Syntaxbaum und Importnamen zugeordnet. Bei den übrigen Sprachen sind konkrete API-Muster ausschlaggebend. PHP-Regeln erfassen ausgewählte OpenSSL- und Sodium-Aufrufe in PHP-Blöcken, Ruby-Regeln verfolgen direkt erzeugte OpenSSL-Schlüssel. Die Java/Kotlin-Regeln ordnen auch mehrzeilige JCA-Aufrufe mit literaler Algorithmusangabe ihrer Rolle zu. In JavaScript und TypeScript werden unter anderem importierte Node-Crypto-Aufrufe und Web-Crypto-Operationen mit konstanter Algorithmusangabe erkannt. Dynamisch geladene Schlüsseltypen, Aliase und indirekt gesetzte Parameter können eine manuelle Prüfung erfordern. Auf dem Mac kommen CryptoKit, Security.framework, SwiftPM, erzeugte Xcode-Plists und ATS-Regeln hinzu. Im Info-Plist-Bericht steht der Schlüsselpfad einschließlich betroffener Ausnahmedomain. [Leitfaden für Apple-Projekte](skills/pq-transition/references/macos.md)

**Electron-Apps.** Übergib `scan` den Quellbaum, eine lokale `.app` oder direkt ihr `app.asar`. Der Skill bewertet die beobachteten Kryptoverfahren und ihre Nutzung in Main, Preload und Renderer, nennt Abdeckung und offene Laufzeitnachweise und legt priorisierte Änderungen zur Auswahl vor. Der Leitfaden unterscheidet den Chromium- vom Node-Netzwerkpfad und den Schutz im Schlüsselbund von der Verschlüsselung exportierter Daten. [Electron-App prüfen](skills/pq-transition/references/electron.md)

**Grenzen.** Der Scan gibt Dateipfade, Befundart und Position aus. Schlüsselcontainer werden über ihre Namen erfasst. Quelltextausschnitte und Schlüsselwerte erscheinen nicht im Bericht. Tests sind optional. Bei einem Quellscan werden typische Buildverzeichnisse, Abhängigkeitenverzeichnisse, Umgebungsdateien und symbolische Links übersprungen. Eine unlesbare oder über 1 MiB große relevante Datei erzeugt eine Prüflücke. Ausgelassene Dateitypen und Verzeichnisse erscheinen als Zähler. Dynamische Algorithmuswahl, Wrapper, eigene Manifestnamen und externe Dienste brauchen ergänzende Prüfung anhand der Anwendung.

**Vergleich.** Version 1.1.1 verwendet Regelversion 3. Die JavaScript- und TypeScript-Regeln berücksichtigen bei Node-Kryptoaufrufen den Import. Beim Umstieg von 1.0 oder 1.1.0 erstelle und prüfe eine neue Baseline auf demselben Quellstand. So kannst du Änderungen durch die Erkennung von späteren Projektänderungen unterscheiden.

Der Fingerabdruck bindet Regel und relativen Pfad an die getrimmte Fundzeile bzw. den semantischen Plist-Schlüssel. Doppelte Fundstellen werden gezählt. Zusätzliche Zeilen oberhalb eines Treffers ändern seine Zuordnung nicht. Umbenennungen oder Bearbeitungen einer Fundzeile können Abgänge und Zugänge erzeugen. Ein Abgang ist ein Prüfhinweis. Bei unvollständigem Inventar werden keine Abgänge behauptet. Als CI-Baseline einen geprüften, vertrauenswürdigen Bericht mit derselben Regelversion und derselben Testauswahl verwenden.

## TLS an einem benannten Endpunkt prüfen

```sh
python3 "$PQ" tls "$HOST" --port 443 --format json
python3 "$PQ" tls "$HOST" --profile hybrid
python3 "$PQ" tls "$HOST" --profile classical
```

Jeder Aufruf prüft genau eine TLS-1.3-Verbindung. Das Standardprofil beobachtet das Angebot des lokalen OpenSSL. Die beiden gezielten Profile prüfen die Unterstützung von X25519MLKEM768 und den klassischen Fallback. Exit 0 bestätigt das Ziel des Profils. Exit 1 meldet eine klassische Aushandlung beim Standardangebot. Exit 2 steht für ein ausstehendes Ergebnis, etwa bei einem Zertifikatsfehler, einem fehlgeschlagenen Handshake oder einer unbekannten Gruppenkennung.

Der Prüfer sucht OpenSSL ab 3.5 im Suchpfad und auf dem Mac zusätzlich in den üblichen Homebrew-Verzeichnissen für Apple Silicon und Intel sowie bei MacPorts. Mit `PQ_OPENSSL=/absoluter/pfad/zu/openssl` ist die Auswahl verbindlich. Der Test verwendet den Trust Store dieses OpenSSL. Für einen URLSession-Client gehört ein eigener Test auf dem unterstützten macOS zum Migrationsvorschlag. [OpenSSL s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/)

## Aufbau und Entwicklung

| Bestandteil | Verantwortung |
|---|---|
| [SKILL.md](skills/pq-transition/SKILL.md) und [Leitfäden](skills/pq-transition/references/) | Auftrag, Lesemodus, Freigabe, Migration und Abnahme |
| [inventory.py](skills/pq-transition/scripts/pqtransition/inventory.py) | Dateiauswahl, sicheres Einlesen, Abdeckung und Fingerabdrücke |
| [rules.py](skills/pq-transition/scripts/pqtransition/rules.py) und [apple.py](skills/pq-transition/scripts/pqtransition/apple.py) | Befunde aus Quelltext, Konfiguration und Apple-Plists |
| [polyglot.py](skills/pq-transition/scripts/pqtransition/polyglot.py) und [electron.py](skills/pq-transition/scripts/pqtransition/electron.py) | Sprachspezifische Aufrufe, Node- und Web-Crypto sowie Prozesszuordnung in Electron |
| [asar.py](skills/pq-transition/scripts/pqtransition/asar.py) | Begrenztes Lesen gepackter Electron-Dateien |
| [report.py](skills/pq-transition/scripts/pqtransition/report.py) | Baseline-Vergleich, CI-Entscheidung und Markdown-Bericht |
| [tls.py](skills/pq-transition/scripts/pqtransition/tls.py) | OpenSSL-Auswahl, Identitätsprüfung und Auswertung des Handshakes |

```sh
python3 -B -m unittest discover -s tests -v
PQ_TRANSITION_TEST_TLS_LOCAL=1 python3 -B -m unittest discover -s tests -v
```

Nach Änderungen am Skill aktualisiert `python3 tools/package_skill.py` das ZIP für die Landingpage. Die CI vergleicht dessen Inhalt mit dem Skill-Ordner.

Die zweite Variante startet lokale TLS-Testserver mit kurzlebigen Zertifikaten. Für die vollständigen Hybridtests braucht die jeweilige Testlaufzeit passende TLS-Unterstützung. Die beiden Beispielkonfigurationen lassen sich mit einem aktuellen OpenSSL auch über die CLI prüfen.

## Lizenz und Herkunft

Privates Forschungs- und Schulungsprojekt. PQ Transition steht unter der [MIT-Lizenz](LICENSE). Der vollständige Lizenztext liegt auch im Skill-ZIP.

Die Idee eines agentengestützten PQC-Migrationsskills stammt aus [DrCintas/quantum-safe](https://github.com/DrCintas/quantum-safe). Code, Erkennungsregeln, Leitfäden, Beispiele und Tests in diesem Projekt wurden eigenständig entwickelt.

## Nutzung und Haftung

Mit der Veröffentlichung meiner Beiträge übernehme ich **keine Garantie** für Fehlerfreiheit, Sicherheit oder Eignung für einen bestimmten Zweck. Ich verpflichte mich damit auch nicht zu Support, Wartung oder Updates.

Bei **leichter Fahrlässigkeit** hafte ich nur für die Verletzung wesentlicher Vertragspflichten. Wesentlich sind Pflichten, die eine ordnungsgemäße Durchführung des Vertrags erst ermöglichen und auf deren Einhaltung die andere Vertragspartei regelmäßig vertrauen darf. Der Ersatz ist dann auf den bei Vertragsschluss vorhersehbaren, vertragstypischen Schaden begrenzt.

Diese Grenzen gelten **nicht** bei Vorsatz, grober Fahrlässigkeit, Schäden aus der Verletzung von Leben, Körper oder Gesundheit, arglistig verschwiegenen Mängeln oder im Umfang einer übernommenen Garantie. Dieselben Regeln gelten für das Verhalten meiner gesetzlichen Vertreter und Erfüllungsgehilfen.

Zwingende gesetzliche Ansprüche, insbesondere aus der Produkthaftung, bleiben unberührt. Diese Hinweise ändern keine Lizenz und erweitern meine Haftung nicht.

[Impressum](https://godmodeai2025.github.io/MarkZimmermann/#haftung)
