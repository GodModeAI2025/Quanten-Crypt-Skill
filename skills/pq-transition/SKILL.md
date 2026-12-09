---
name: pq-transition
license: Apache-2.0
description: Prüfe Projekte lesend auf Post-Quanten-Migrationsbedarf, lege nummerierte Änderungen vor und setze ausschließlich ausdrücklich freigegebene Vorschläge um. Für Kryptografie-Inventar, hybrides TLS, Schlüsselschutz und Signaturen.
---

# PQ Transition

## 1. Projekt lesend prüfen

Jeder Auftrag beginnt mit einem lesenden Inventar. Das gilt auch für „Migriere dieses Projekt“, für eine neue Anwendung und für Aufträge mit bereits genanntem Zielverfahren. Bis zur Auswahl konkreter Vorschläge bleibt das Zielprojekt schreibgeschützt. Das umfasst Quelltext, Berichte, Tests, Abhängigkeiten, Build-Ausgaben, Konfiguration, CI und Agentenregeln. Installationen, Commits, Deployments und Änderungen an Diensten oder Schlüsseln gehören ebenfalls erst in einen ausdrücklich freigegebenen Umfang. Verwende für die Bestandsaufnahme Werkzeuge, die auch keine Caches im Zielprojekt anlegen.

Führe den Scanner aus dem Verzeichnis des installierten Skills aus. `REPO` bezeichnet den Zielpfad. Beide Befehle geben ihr Ergebnis auf der Konsole aus.

```sh
python3 scripts/pq.py scan "$REPO"
python3 scripts/pq.py scan "$REPO" --format json
```

Prüfe bei einer vorliegenden JSON-Baseline mit `--baseline "$BASELINE"` auf Veränderungen. Ein verschwundener Treffer kann durch eine Umbenennung oder fehlende Abdeckung entstehen. Nenne gescannte und ausgelassene Eingaben. Verfolge Konfigurations- und Bibliothekshinweise bis zur realen Nutzung. Übernimm bei Schlüsselfunden nur Materialtyp und Fundort.

Für Electron kann das Ziel auch eine ausdrücklich benannte lokale `.app` oder `app.asar` sein. Folge dem [Electron-Leitfaden](references/electron.md) vom Main-Einstieg über Preload und IPC bis zum Renderer. Bewerte je Datenweg Schlüsselablage, Kryptoverfahren, Netzwerkclient und offene Nachweise. Ordne Prozessisolation und Update-Signaturen ihren eigenen Schutzzielen zu.

Untersuche pro Datenweg Schlüsselaustausch, Schlüsselschutz und Signaturen. Priorisiere nach Schutzdauer der Daten, Möglichkeit einer heutigen Aufzeichnung, Migrationsdauer und Abhängigkeiten. Bei einem neuen Projekt gehe von den bekannten Gegenstellen, Speicherdauern und Plattformvorgaben aus. Ein Eintrag in einer Gruppenliste belegt die Konfiguration. Die tatsächlich gewählte Gruppe braucht einen Handshake an einem eigens beauftragten Endpunkt.

## 2. Vorschläge vorlegen und Auswahl abwarten

Liefere das Inventar und die Vorschläge im Chat. Auf ausdrücklichen Wunsch kann der Bericht in eine benannte Datei außerhalb des Zielprojekts gehen. Eine Datei im Zielprojekt braucht einen eigenen oder ausdrücklich darauf erweiterten Vorschlag.

Gib jedem Vorschlag eine stabile Nummer und begrenze ihn auf eine fachlich prüfbare Änderung. Führe für jede Nummer diese Punkte auf.

- Befund mit Fundstelle, Belegart und Sicherheit der Einschätzung.
- Zielkomponente, betroffene Dateien und geplante Änderung einschließlich neuer Dateien.
- Grund, erwartete Wirkung, Risiken und Auswirkungen auf bestehende Verbraucher oder Daten.
- Konkrete Verifikation, erwartetes Ergebnis und Weg zurück zum vorherigen Verhalten.

Frage im Chat **„Welche Vorschläge soll ich umsetzen?“** und warte auf eine ausdrückliche Auswahl der vorgelegten Vorschläge. Eine allgemeine Migrationsbitte, ein positiver Test, Schweigen oder eine frühere Freigabe für ein anderes Projekt erteilen keine Freigabe. Bei einem ausdrücklich auf Analyse begrenzten Auftrag endet die Arbeit mit dem Bericht. Gibt es keinen begründeten Änderungsvorschlag, benenne stattdessen die verbleibenden Prüflücken.

**Beispiel für einen Vorschlag**

> **1 · Hybride TLS-Gruppe für den Archivdienst anbieten.** In `deploy/archive-tls.cnf:12` lässt `Groups = X25519` nur die klassische Gruppe zu. Der Konfigurationsbefund ist sicher. Welche Datei im laufenden Dienst geladen ist, bleibt offen. In dieser Datei ergänze ich X25519MLKEM768 und erhalte X25519 für bestehende Clients. In `tests/test_archive_tls.py` ergänze ich zwei Handshakes mit dem tatsächlich geladenen Profil. Der größere Handshake kann ältere Proxies belasten. Erwartet werden eine verifizierte hybride Verbindung und eine funktionierende klassische Verbindung. Für die Rücknahme wird die frühere Gruppenliste wiederhergestellt.
>
> Bei einer Antwort wie „Nur Vorschlag 1 umsetzen und lokal testen“ sind die beiden genannten Dateien und ihre lokalen Prüfungen freigegeben. Eine Änderung am produktiven Proxy benötigt eine eigene Entscheidung.

## 3. Ausschließlich die Auswahl umsetzen

Gleiche vor dem ersten Schreibzugriff die ausgewählten Nummern und den aktuellen Arbeitsstand ab. Erhalte fremde und bereits vorhandene Änderungen. Setze genau die ausgewählten Schritte und ihre Prüfungen um. Bei weiteren betroffenen Systemen, neuen Schreibzielen oder einer wesentlich anderen Umsetzung halte den betroffenen Schritt an, lege den geänderten Vorschlag vor und warte erneut auf Freigabe.

Nutze bei Bedarf die [Migrationsmuster](references/migration.md), die [Plattformhinweise](references/plattformen.md) und für Apple-Projekte die [macOS-Anleitung](references/macos.md). Für einen ausdrücklich vorgesehenen TLS-Endpunkt prüft `python3 scripts/pq.py tls "$HOST" --port "$PORT"` die Aushandlung mit dem lokalen Standardangebot. Die Profile `--profile hybrid` und `--profile classical` prüfen gezielt hybride Unterstützung und klassischen Fallback. Halte Endpunkt, Zeitpunkt, Angebotsprofil und ausgehandelte Gruppe fest.

Berichte je genehmigter Nummer über die tatsächliche Änderung, Testergebnisse und offene Nachweise. Verwende dafür die [Berichtsvorlage](references/bericht.md). Eine Freigabe zur lokalen Umsetzung deckt nur die vorgestellten Ressourcen und Aktionen ab.
