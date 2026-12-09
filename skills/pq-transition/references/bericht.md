# Bericht zur Post-Quanten-Migration

Liefere den Bericht zunächst im Chat oder auf ausdrücklichen Wunsch an einen benannten Ausgabeort außerhalb des Projekts. Das Anlegen oder Aktualisieren eines Projektberichts braucht die Freigabe des zugehörigen Vorschlags. Nimm nur tatsächlich ausgeführte Prüfungen in die Ergebnisse auf.

## Geltungsbereich

Gib Revision oder Arbeitsstand, Datum, Auftrag, gescannte Verzeichnisse und untersuchte Umgebungen an. Übernimm aus dem Scanner die geprüften und ausgelassenen Eingaben samt Gründen. Nenne fehlende Komponenten, etwa den CDN-Endpunkt, eine native Bibliothek oder Backup-Software eines anderen Teams.

## Änderungsvorschläge und Entscheidungen

Führe jede vorgeschlagene Änderung unter ihrer Nummer mit Fundstelle, Belegart und Sicherheit der Einschätzung, Zieldateien, geplantem Eingriff, Begründung, Wirkung, Risiken, Testkriterium und Rücknahme auf. Im ersten Bericht steht der Entscheidungsstatus auf „vorgeschlagen“. Nach einer Auswahl vermerke, welche Nummern und Schritte ausdrücklich genehmigt wurden. Halte die tatsächliche Umsetzung und die beobachteten Ergebnisse getrennt davon fest.

| Datenweg und Rolle | Fundort oder Betriebsbeleg | Schutzdauer und Priorität | Entscheidung und Stand |
|---|---|---|---|
| Dokumentarchiv, Verpacken des Datenschlüssels | Produktiv verwendeter Aufruf und dessen Aufrufer | Zehn Jahre gemäß Archivvorgabe, langfristige Vertraulichkeit | Leser für beide Formate im Test geprüft. Schreibumschaltung wartet auf den Exportdienst. |

Ersetze die Beispielzeile durch eigene Ergebnisse. Gib für Quelltext die Regel-ID, falls vorhanden, und `Datei:Zeile` an. Bei einer Gegenprüfung helfen Laufzeit, Konfiguration oder ein konkreter Datenfluss, den Treffer einzuordnen. Belege zentrale Aussagen mit einem Verweis auf die Änderung oder den Test. Benenne ungeklärte Schutzdauer und daraus folgende Unsicherheit. Bei Baseline-Vergleichen erkläre auffällige Zugänge und Abgänge.

## Prüfergebnisse

| Pfad oder Vertrag | Test und Umgebung | Erwarteter Wert | Beobachtung und Ergebnis |
|---|---|---|---|
| TLS eines benannten Endpunkts | Endpunkt, Zeitpunkt, Clientversion und Angebotsprofil | Aktivierte Zielgruppe oder zulässiger klassischer Fallback | TLS-Version, geprüfte Identität, ausgehandelte Gruppe oder Grund für einen offenen Nachweis |
| Gespeicherte Objekte | Alte und neue Fixtures, Wiederherstellung | Beide Formate lesbar, beschädigte Hülle abgewiesen | Testfall und Ergebnis |
| Signierte Artefakte | Tatsächlicher Verbraucher und Testschlüssel | Neues Profil zulässig, verändertes Artefakt abgewiesen | Testfall und Ergebnis |

Entferne unzutreffende Zeilen. Bei nicht ausführbaren Prüfungen dokumentiere den fehlenden Zugang, das Werkzeug oder die erforderliche Version.

## Betrieb und offene Arbeit

Führe pro Änderung den letzten sicheren Rückkehrpunkt, die Rücknahme des Schreibers und die weiterhin benötigten Leser und Schlüssel auf. Gib für externe Abhängigkeiten jeweils das betroffene System, die zuständige Stelle, den nächsten Nachweis und das Abschlusskriterium an. Fasse verbleibende klassische Verfahren anhand ihrer konkreten Rolle zusammen.
