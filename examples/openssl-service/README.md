# Einen TLS-Dienst schrittweise umstellen

Ein interner Archivdienst soll den hybriden Schlüsselaustausch anbieten. Bestehende TLS-1.3-Clients mit X25519 müssen ihn weiterhin erreichen. Der einzige Unterschied zwischen [Ausgangszustand](before/tls.cnf) und [Zielzustand](after/tls.cnf) ist die Gruppenliste des benannten OpenSSL-Profils `archive_api`. [OpenSSL-Konfigurationsprofile](https://docs.openssl.org/3.5/man5/config/#ssl-configuration)

Vom Stammverzeichnis des Projekts aus startet dieser Befehl den Inventarvergleich und die Verbindungsprüfungen. Benötigt werden Python ab 3.9 und ein lokales OpenSSL ab 3.5 mit Unterstützung für X25519MLKEM768. Der Test verwendet dieselbe OpenSSL-Auswahl wie der Skill.

```sh
PQ_TRANSITION_TEST_TLS_LOCAL=1 python3 -m unittest discover -s tests -p test_migration_example.py -v
```

Der Test übergibt die jeweilige Datei per `OPENSSL_CONF` an `s_server` und wählt `-ssl_config archive_api`. Beide Prozesse lauschen nacheinander an einem freien Port auf 127.0.0.1. Der Client vertraut für diesen Lauf dem eigens erzeugten Zertifikat und prüft dessen IP-Adresse. Das temporäre Verzeichnis mit Testschlüssel und Zertifikat wird anschließend entfernt.

| Prüfpunkt | Vorher | Nachher |
|---|---|---|
| Inventar der aktiven Konfigurationsdatei | `classical-groups`, CI-Schwelle `medium` schlägt an | `pq-observed`, Baseline-Vergleich passiert |
| Standardangebot des lokalen OpenSSL-Clients | X25519 | X25519MLKEM768 |
| Auf X25519MLKEM768 begrenztes Clientangebot | Kein gemeinsamer Schlüsselaustausch | X25519MLKEM768 |
| Auf klassische Gruppen begrenztes Clientangebot | – | X25519 |

Ein weiterer Verbindungsversuch mit abweichendem Zertifikatsnamen muss scheitern. Der Test bestätigt den Schlüsselaustausch mit den beiden Beispielkonfigurationen. Für den realen Dienst sind der tatsächliche TLS-Abschluss und die ältesten unterstützten Clientversionen eigene Prüfpunkte. Das Testzertifikat verwendet weiterhin eine klassische EC-Signatur.
