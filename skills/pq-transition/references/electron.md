# Eine Electron-App bewerten

## Das Prüfziel festhalten

Prüfe den angegebenen Quellbaum, ein vorhandenes macOS-App-Bundle oder ein ausdrücklich benanntes ASAR-Archiv. Wechsle für die folgenden Beispielaufrufe in den Skill-Ordner.

```sh
python3 scripts/pq.py scan "/Pfad/zum/Quellprojekt"
python3 scripts/pq.py scan "/Pfad/Archiv.app" --format json
python3 scripts/pq.py scan "/Pfad/Archiv.app/Contents/Resources/app.asar"
```

Nenne im Bericht Eingabeart und bekannte Buildversion. Ein Quellbefund lässt sich einer bearbeitbaren Datei zuordnen. Ein Befund in einem Paket belegt ausgelieferten Inhalt und braucht für die Änderung den zugehörigen Quellstand. Ein isoliertes ASAR umfasst nur einen Teil der Auslieferung. Beispielsweise können native Module in `app.asar.unpacked` und weitere Helfer im App-Bundle liegen. Halte unlesbare Einträge, gebündelten oder minimierten Code, native Bibliotheken und nachgeladene Inhalte als Grenzen fest. Kopple das Inventar an die Abdeckungsangaben des Scanners. Die Erstprüfung liest Dateien lokal und lässt die Anwendung geschlossen. [Electron zu ASAR und externen Dateien](https://www.electronjs.org/docs/latest/tutorial/asar-archives)

## Eine Funktion durch die Prozesse verfolgen

Beginne mit einer konkreten Nutzeraktion, etwa „Archiv exportieren“. Lies im `package.json` den Einstiegspunkt `main`, verfolge das zugehörige Fenster und die geladenen Skripte. Dokumentiere für jede Station, welche Daten sie erhält, mit welchem Schlüssel sie arbeiten darf und welchen Nachweis du hast. Beim Paket kann die Zuordnung zur ursprünglichen Quelldatei offenbleiben. [Prozessmodell](https://www.electronjs.org/docs/latest/tutorial/process-model)

| Station | Was prüfen? |
|---|---|
| Main und gegebenenfalls Utility | Suche den konkreten Aufruf etwa von `node:crypto`, einem nativen Modul, `safeStorage` oder einem Netzwerkclient. Ordne die Operation dem Schlüsseltransport, der Datenverschlüsselung oder einer Signatur zu. |
| Preload und IPC | Verfolge die von `contextBridge` veröffentlichten Methoden bis zum IPC-Handler. Kläre, ob über die Grenze ein Schlüssel, ein Klartext, ein verschlüsselter Wert oder nur ein eng begrenzter Auftrag geht. |
| Renderer | Ordne `crypto.subtle` anhand von Operation und Algorithmus ein. `wrapKey` mit RSA-OAEP, `sign` mit ECDSA und `digest` mit SHA-256 erfüllen unterschiedliche Aufgaben. Prüfe, ob die Operation tatsächlich lokal läuft oder der Renderer einen Auftrag an Main sendet. |

Prüfe Node- und Web-Crypto-Funktionen gegen die mitgelieferte Electron-, Node- und Chromium-Version. Vorhandene Bibliotheken und Algorithmusnamen liefern Hinweise. Ein Funktionstest mit dem ausgelieferten Stack und flüchtigen Testschlüsseln belegt die jeweilige Operation. Bei einer reinen Analyse beschreibe den noch erforderlichen Test. [Node Web Crypto](https://nodejs.org/api/webcrypto.html)

## Vier getrennte Nachweise

- **Daten auf dem Gerät.** Electron stellt `safeStorage` im Main-Prozess bereit. Auf macOS schützt der Schlüsselbund das zugehörige Schlüsselmaterial. Verfolge, welchen Wert die Anwendung damit ver- und entschlüsselt und wo sie die resultierenden Bytes speichert. Für eine verschlüsselte Archivdatei gehören zusätzlich Datenformat, Datenverschlüsselungsschlüssel, Empfänger und Wiederherstellung ins Inventar. [Electron safeStorage](https://www.electronjs.org/docs/latest/api/safe-storage)
- **Netzwerk.** Renderer-`fetch` und Electrons `net.fetch` nutzen Chromium. `node:https` und `node:tls` nehmen den Node-Pfad. Ermittele pro Verbindung Client, Gegenstelle und TLS-Abschluss, einschließlich vorgeschalteter Proxys. Ein OpenSSL-Test beschreibt seinen eigenen Handshake. Für den App-Nachweis plane nach Freigabe den echten Electron-Aufruf an einem benannten Testendpunkt und den Nachweis der dort ausgehandelten Gruppe. [Electron net](https://www.electronjs.org/docs/latest/api/net)
- **Prozesssicherheit.** Prüfe effektive Fenstereinstellungen, Sandbox, Context Isolation und die Validierung von Absendern und Parametern an privilegierten IPC-Methoden. Dokumentiere Auswirkungen als Befunde zur Zugriffskontrolle. Für die verwendeten Kryptoverfahren braucht es eigene Belege. [Electron-Sicherheitsleitfaden](https://www.electronjs.org/docs/latest/tutorial/security)
- **Auslieferung.** Erfasse App-Signatur, unter macOS gegebenenfalls Notarisierung, verwendeten Updater und die Prüfung von Update-Artefakten. Verknüpfe vorhandene Belege mit der untersuchten Buildversion. Eine gültige App-Signatur sagt etwas über die Herkunft der Anwendung aus. Dokumente, die sie für ihre Nutzer signiert, haben eigene Schlüssel und Prüfer. [Code Signing](https://www.electronjs.org/docs/latest/tutorial/code-signing) · [autoUpdater](https://www.electronjs.org/docs/latest/api/auto-updater)

## Aus Befunden Vorschläge machen

Berichte pro Datenweg Fundstelle, beobachtete Operation, Schutzdauer, mögliche Aufzeichnung, offene Fragen und Priorität. Kennzeichne, ob ein Befund aus Quelltext, Paketinhalt, wirksamer Konfiguration oder einer gemessenen Ausführung stammt. Wo Belege fehlen, benenne den nächsten überprüfbaren Schritt.

Für einen Archivdienst könnten sich die folgenden Prioritäten ergeben.

1. **Zuerst den Schlüsselschutz langjähriger Exporte ändern.** Wenn der bestätigte Exportpfad einen Datenschlüssel mit RSA-OAEP verpackt, benenne Exporter und Importer, Formatkennung und betroffene Empfänger. Schlage einen vom Zielsystem unterstützten versionierten Schlüsselumschlag vor. Plane Alt- und Neuleser, eine abgewiesene falsche Empfängeridentität und einen Rückweg über den bisherigen Schreibmodus. Bereits erzeugte neue Archive brauchen weiterhin einen passenden Leser.
2. **Den TLS-Pfad der Synchronisation nachweisen.** Wenn nur die Serverkonfiguration vorliegt, schlage zuerst einen lokalen Abnahmetest für den identifizierten Chromium- oder Node-Client vor. Nenne Testdatei, Endpunkt, benötigtes Vertrauen und erwartete Gruppe. Ein Umbau am Gateway erhält eine eigene Nummer, sobald dessen Bedarf und Zuständigkeit feststehen.

Ersetze diese Beispiele durch Vorschläge für die untersuchte App. Frage nach den ausgewählten Nummern und warte ihre Freigabe ab. Bei einem reinen Bewertungsauftrag endet die Arbeit mit dem Bericht.

## Grenzen des Archivscans

Der Leser verarbeitet einen ASAR-Index bis 8 MiB und höchstens 50.000 Einträge. Für ausgewählte Dateiinhalte gelten 1 MiB pro Datei und insgesamt 64 MiB pro Archiv. Nicht lesbare, ausgelagerte oder verlinkte relevante Einträge und ein fehlender Anwendungseinstieg erscheinen als Prüflücken. Übersprungene native Module und Bytecode werden gezählt. Der Archivleser prüft Struktur und Grenzen der Datenbereiche. Für die Integrität des ausgelieferten Pakets sind separat die Signatur und Build-Nachweise zu prüfen.
