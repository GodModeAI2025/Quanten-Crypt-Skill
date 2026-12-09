# Plattform und Nachweis

Ermittle die Laufzeit zunächst lesend aus vorhandenen Build-Metadaten, Lockdatei und Deployment-Konfiguration. Ein lokal installiertes Kommando kann mit anderen Bibliotheken oder Richtlinien gebaut sein als der Dienst. Verwende die zur eingesetzten Version gehörende Dokumentation. Nimm notwendige Änderungen und Tests in den nummerierten Vorschlag auf. Führe sie nach ausdrücklicher Auswahl im freigegebenen Umfang aus.

## Go – eine veraltete Gruppenliste ablösen

Ein Go-Dienst nimmt TLS-Verbindungen direkt an. Seine Konfiguration beschränkt `tls.Config.CurvePreferences` auf X25519 und P-256. Der Betrieb möchte hybride Verbindungen ermöglichen und beide klassischen Gruppen für bestehende Clients erhalten. Ist die Auswahl ausdrücklich vorgegeben, ergänze die zugelassene Hybridgruppe im bestehenden Konfigurationspfad.

```go
CurvePreferences: []tls.CurveID{
    tls.X25519MLKEM768,
    tls.X25519,
    tls.CurveP256,
},
```

In einer Umgebung mit freigegebenen Laufzeitvorgaben kann die explizite Beschränkung stattdessen entfallen. Ab Go 1.24 gehört `X25519MLKEM768` zur Standardauswahl. Ermittele die effektiven `GODEBUG`-Einstellungen. Eine explizite Liste bestimmt die Auswahlmenge, die Reihenfolge bewertet Go intern. [Go 1.24, Änderungen in crypto/tls](https://go.dev/doc/go1.24#cryptotls)

Teste den Konstruktor, den auch der Dienst aufruft. Starte damit einen lokalen Testserver mit Testzertifikat. Ein Client mit eigenem Testvertrauen und ausschließlich `tls.X25519MLKEM768` muss den regulären HTTP-Endpunkt erreichen. Wiederhole mit einem Client, der ausschließlich X25519 anbietet, falls Kompatibilität vereinbart ist. Prüfe je Verbindung die Nutzantwort, die geprüfte Kette, TLS 1.3 und die konkrete Gruppe. Go stellt diese ab 1.25 in `resp.TLS.CurveID` bereit. Mit älteren Laufzeiten nutze für die Gruppe den gebündelten TLS-Prüfer an einem ausdrücklich vorgesehenen Testendpunkt mit passender Vertrauenskette. Wiederhole den Standardtest am tatsächlichen Terminierungspunkt, sobald dieser im Auftrag liegt. [Go ConnectionState](https://pkg.go.dev/crypto/tls#ConnectionState) · [Go httptest](https://pkg.go.dev/net/http/httptest#NewUnstartedServer)

## Weitere Umgebungen

| Plattform | Wo entscheiden und prüfen |
|---|---|
| Node.js | Ermittle im Zielprozess `process.versions.openssl` und wer den `SecureContext` erzeugt. Eine explizite `ecdhCurve`-Liste kann TLS-1.3-Gruppen begrenzen. Prüfe den Kontext des tatsächlichen virtuellen Hosts. Bei TLS am Proxy gehört die äußere Gruppenrichtlinie dorthin. [Node.js TLS](https://nodejs.org/api/tls.html#tlscreatesecurecontextoptions) |
| Python | Ermittle `ssl.OPENSSL_VERSION` mit dem Interpreter des Dienstes. Folge dem HTTP-Client oder Server bis zum verwendeten `SSLContext`. Behalte Zertifikatsprüfung und Hostnamenprüfung bei. Prüfe das Resultat mit dem Client oder Terminator, der tatsächlich ausgeliefert wird. [Python ssl](https://docs.python.org/3/library/ssl.html) |
| Java | Identifiziere den aktiven JSSE-Provider. Bei SunJSSE können `jdk.tls.namedGroups` und explizite `SSLParameters` das Angebot beeinflussen. Berücksichtige die Sicherheitsrichtlinie der konkreten JRE und teste mit dem von der Anwendung erzeugten Client oder Listener. [Oracle JSSE Reference Guide](https://docs.oracle.com/en/java/javase/27/security/java-secure-socket-extension-jsse-reference-guide.html) |
| .NET | Bei Anwendungs-KEM und Signaturen sind Betriebssystem und Provider entscheidend. Prüfe `MLKem.IsSupported` bzw. `MLDsa.IsSupported` im Zielimage und führe die benötigte Operation mit einem Testschlüssel aus. Für Transport untersuche `SslStream` oder den vorgeschalteten Server separat. [Microsoft zur plattformabhängigen Kryptografie](https://learn.microsoft.com/dotnet/standard/security/cross-platform-cryptography) |
| Rust | Ermittle aus Features und Initialisierung, welcher `rustls::crypto::CryptoProvider` tatsächlich am Client oder Server steckt. Eine Gruppe im Katalog des `aws_lc_rs`-Providers kann in dessen effektiven `kx_groups` fehlen. Prüfe den konfigurierten Provider und anschließend die Aushandlung. [rustls CryptoProvider](https://docs.rs/rustls/latest/rustls/crypto/struct.CryptoProvider.html) · [Gruppen im aws-lc-rs-Provider](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/index.html) |
| OpenSSH | Ermittle die effektive `KexAlgorithms`-Konfiguration für den konkreten Host inklusive Includes und Match-Regeln. OpenSSH unterstützt unter anderem `mlkem768x25519-sha256`. Belege die ausgehandelte Gruppe mit einem autorisierten, hostschlüsselgeprüften SSH-Handshake. Erfasse Hostschlüssel- und Benutzer-Signaturverfahren separat. Der gebündelte TLS-Prüfer spricht TLS. [OpenSSH zu Post-Quanten-Verbindungen](https://www.openssh.org/pq.html) |

Fehlt auf einer Zielplattform das benötigte Profil, dokumentiere den genauen Provider, die betroffenen Nutzer, die vorhandene Schutzmaßnahme und die nächste prüfbare Voraussetzung. Nutze eine Anbieterspezifikation und einen erfolgreichen Test auf der jeweiligen Plattform als Grundlage für eine Freigabe.
