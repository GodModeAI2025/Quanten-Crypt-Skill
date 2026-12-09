# Migrationsmuster

Nutze diese Muster beim lesenden Inventar, um umsetzbare Vorschläge zu beschreiben. Die Arbeitsschritte gelten jeweils erst nach ausdrücklicher Auswahl des betreffenden Vorschlags. Trenne lokale Codeänderungen, Rollout, Bestandsumschlüsselung und Schlüsselstilllegung, damit sich deren Umfang einzeln freigeben lässt.

## Den richtigen Vertrag ändern

| Aufgabe | Geeigneter Eingriff | Abnahmekriterium |
|---|---|---|
| Eine Verbindung gegen spätere Entschlüsselung schützen | Ein von beiden Enden unterstütztes hybrides Schlüsselaustauschverfahren im bestehenden Transportprotokoll aktivieren. | Mit der Zielkonfiguration kommen authentisierte Verbindungen zustande. Das Ist-Profil handelt die erwartete Gruppe aus. Der älteste unterstützte Client verhält sich gemäß Richtlinie. |
| Vertrauliche Bestandsdaten schützen | Datenverschlüsselung, Verpackung des Datenschlüssels, Sicherungen und Exportwege einzeln untersuchen. Bei betroffenem Schlüsselschutz eine kompatible Hülle des Anbieters einführen. | Neue Daten überstehen einen Neustart. Ein archiviertes Altobjekt bleibt im Wiederherstellungstest lesbar. Ein fremder Mandant oder eine beschädigte Hülle wird abgewiesen. |
| Herkunft und Integrität belegen | Signaturformat, Herausgeber, Vertrauensanker und jeden Verifizierer erfassen. Ein unterstütztes Signaturprofil wie ML-DSA oder SLH-DSA anhand von Protokoll, Schlüsselverwaltung, Paketgröße und Verifikationsdauer auswählen. | Der reale Verbraucher akzeptiert die gültige Signatur und verwirft veränderte Nutzdaten, fremde Schlüssel und unzulässige Algorithmen. |

ML-KEM stellt ein gemeinsames Geheimnis her. ML-DSA und SLH-DSA sind Signaturverfahren. Bei Anwendungsprotokollen muss die Spezifikation auch Authentisierung, Schlüsselnutzung und Nachrichtenformat festlegen. Nutze dafür die Implementierung des Protokolls. Das Zusammensetzen einzelner Primitive wäre ein eigener Protokollentwurf. [NIST-Standards für Post-Quanten-Kryptografie](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards)

## Gespeicherte Daten – eine Schlüsselhülle umstellen

**Beispiel.** Ein Archiv speichert den mit AEAD verschlüsselten Dokumentinhalt und separat einen mit RSA-OAEP verpackten Datenschlüssel. Die Neueinführung eines symmetrischen KMS-Schlüssels für die Hülle kann hier die RSA-Abhängigkeit beseitigen. Prüfe Transport zum KMS, Sicherung und Wiederherstellung, Berechtigungen und Lebensdauer des KMS-Schlüssels als eigene Datenwege. Ein bereits abgeflossener Bestand mitsamt alter Hülle bleibt exponiert.

1. **Format festlegen.** Erfasse alte Felder, fehlende Versionskennungen und bereits vorhandene authentisierte Zusatzdaten. Wähle eine dokumentierte Hülle des eingesetzten Providers. Ordne bekannte Formatversionen serverseitig einer freigegebenen Operation und einem zulässigen Schlüsselbereich pro Mandant zu. Weise unbekannte Kombinationen zurück. Nutze das vom Anbieter unterstützte Verfahren zur Bindung an Objekt oder Mandant. Der Parser darf nach einem Integritätsfehler keine zweite Entschlüsselungsmethode ausprobieren.
2. **Leser erweitern.** Lasse die aktuelle Schreibversion unverändert. Ein explizit als Altformat erkanntes Objekt durchläuft den alten Leser, eine neue Hülle den neuen Leser. Baue Altformat-Fixtures aus synthetischen Testdaten. Prüfe Onlinezugriff, Export, Wiederherstellung und Hintergrundverarbeitung mit beiden Versionen. Erfasse für jede Anwendungsversion, welches Format sie lesen kann.
3. **Schreiber umschalten.** Aktiviere das neue Format erst, wenn alle erforderlichen Leser einschließlich des Rollback-Releases beide verstehen. Speichere Versionskennung, Providerkennung und neue Hülle gemeinsam. Ein per Schalter zurückgesetzter Schreiber kann erneut Altformat erzeugen. Bereits geschriebene neue Datensätze brauchen weiterhin den neuen Leser und seine Schlüssel.
4. **Bestand umhüllen.** Für passende KMS-Ciphertexte kann der Anbieter die Hülle intern umschlüsseln. Bei AWS KMS unterstützt `ReEncrypt` nur die dokumentierten Eingabeformate und passenden Quellschlüssel. Prüfe die Herkunft, bevor du diese Route planst. Bei einem Anwendungscontainer kann die Bibliothek eine unterstützte Migration des gesamten Containers verlangen. Der Dokumentinhalt darf nur unverändert übernommen werden, wenn seine authentisierten Zusatzdaten und sein Schlüssel gültig bleiben. [AWS KMS ReEncrypt](https://docs.aws.amazon.com/kms/latest/APIReference/API_ReEncrypt.html)
5. **Konkurrierende Updates erhalten.** Erzeuge die neue Hülle aus dem gelesenen Stand. Tausche sie nur aus, wenn die Datensatzrevision noch übereinstimmt. Bei einer monotonen Revision lässt sich das in einem einzigen Datenbankbefehl prüfen.

   ```sql
   UPDATE archive_record
      SET wrap_version = 2,
          wrapped_key = :new_wrapped_key,
          wrap_key_id = :target_key_id,
          revision = revision + 1
    WHERE record_id = :record_id
      AND tenant_id = :tenant_id
      AND wrap_version = 1
      AND revision = :observed_revision;
   ```

   Prüfe die Anzahl geänderter Zeilen. Bei null Treffern neu lesen. Ein bereits migrierter Datensatz ist erledigt, eine inzwischen geänderte alte Version wird aus ihrem aktuellen Zustand erneut bearbeitet. Ein fehlgeschlagener Provideraufruf lässt die persistierte Hülle intakt. Teste Unterbrechung, Wiederholung und ein konkurrierendes Update mit geänderter Schlüsselhülle.
6. **Altbestand auslaufen lassen.** Zähle verbleibende Formate, überprüfe eine Rücksicherung und erfasse Aufbewahrungsfristen für offline gelagerte Kopien. Altleser und Zugriff auf Altschlüssel bleiben bis zum nachgewiesenen Ende dieser Verpflichtungen Teil des Betriebsplans. Schlüsselvernichtung ist eine gesonderte Betriebsentscheidung.

## Signaturaussteller und Prüfer koordinieren

Bei JWTs, Release-Artefakten und signierten Dokumenten bestimmt das Format, welche Algorithmuskennung und Schlüsselrepräsentation alle Beteiligten verstehen. Leite die zugelassenen Algorithmen aus der Richtlinie des erwarteten Herausgebers und der Schlüsselrolle ab. Der ungeprüfte Nachrichtenkopf kann nur innerhalb dieser Richtlinie auswählen. Halte Ablaufzeit, Schlüsselaustausch, JWKS-Caches und offline betriebene Verifizierer fest.

Schalte zuerst die Verifizierer für das neue Profil frei. Prüfe mit einem echten alten und einem neuen Testartefakt auch Header-, Zertifikatsketten- und Datenbankgrößen. Aktiviere den neuen Aussteller erst nach dem Interoperabilitätstest. Falls zwei Signaturen vorgeschrieben sind, muss die eingesetzte Formatspezifikation deren gemeinsame Bindung und die Prüfregel definieren. Für bereits signierte Langzeitarchive gelten die ursprünglichen Prüfvoraussetzungen und gegebenenfalls Zeitstempelnachweise weiter.

## Transport an der richtigen Stelle prüfen

Zeichne den Datenweg durch Client, CDN oder Ingress, Service-Mesh und Anwendung. Ein öffentlicher Test erreicht den ersten TLS-Abschluss. Bei eigener Neuverschlüsselung zum Ursprung braucht der zweite Abschnitt seinen eigenen Nachweis. Ein verbesserter Schlüsselaustausch lässt die Signatur der Zertifikatskette als eigene Aufgabe offen.

Vergleiche bei einem Wechsel die tatsächliche Standardaushandlung mit den gezielten Kompatibilitätstests. Ein bewusst eingeschränktes Hybrid-Profil belegt Unterstützung durch die Gegenstelle. Messe bei größeren Handshake-Nachrichten auch Timeouts und Fehler älterer Proxies. Lege vor dem Umschalten fest, ob klassische Gegenstellen weiterhin zulässig sind. Weise eine absichtlich abgelehnte Verbindung nur dann der Gruppenrichtlinie zu, wenn ein kontrollierter Test Zertifikats-, Netzwerk- und Versionsfehler ausschließt.
