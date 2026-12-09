// Ausführen mit dem macOS-26-SDK oder neuer: xcrun swift verify-signatures.swift
import CryptoKit
import Foundation

// Im Beispiel existiert bereits ein v1-Leser für ECDSA-Signaturen im DER-Format.
// Formate, Schlüssel und zulässige Versionen legt die prüfende Anwendung fest.
struct SignatureRecord {
    let version: UInt8
    let signature: Data
}

func legacyAccepts(_ record: SignatureRecord, message: Data, key: P256.Signing.PublicKey) -> Bool {
    guard record.version == 1,
          let signature = try? P256.Signing.ECDSASignature(derRepresentation: record.signature)
    else { return false }
    return key.isValidSignature(signature, for: message)
}

enum VerificationPolicy {
    case transition
    case postQuantumOnly
}

@available(macOS 26, *)
struct TrustedVerifier {
    let legacy: P256.Signing.PublicKey
    let current: MLDSA65.PublicKey

    // Ein fester Anwendungskontext bindet v2-Signaturen an diesen Verwendungszweck.
    static let context = Data("pq-transition.example.release.v2".utf8)

    func accepts(_ record: SignatureRecord, message: Data, policy: VerificationPolicy) -> Bool {
        switch record.version {
        case 1:
            return policy == .transition && legacyAccepts(record, message: message, key: legacy)
        case 2:
            return current.isValidSignature(record.signature, for: message, context: Self.context)
        default:
            return false
        }
    }
}

@available(macOS 26, *)
func runAcceptanceChecks() throws {
    let original = Data("Freigabe 42".utf8)
    let changed = Data("Freigabe 43".utf8)
    let legacy = P256.Signing.PrivateKey()
    let current = try MLDSA65.PrivateKey()
    let verifier = TrustedVerifier(legacy: legacy.publicKey, current: current.publicKey)
    let otherKeys = try TrustedVerifier(legacy: P256.Signing.PrivateKey().publicKey,
                                        current: MLDSA65.PrivateKey().publicKey)

    let v1 = try SignatureRecord(version: 1, signature: legacy.signature(for: original).derRepresentation)
    let v2 = try SignatureRecord(version: 2, signature: current.signature(for: original, context: TrustedVerifier.context))
    let checks = [
        ("Alter Leser akzeptiert v1", legacyAccepts(v1, message: original, key: legacy.publicKey)),
        ("Alter Leser weist v2 ab", !legacyAccepts(v2, message: original, key: legacy.publicKey)),
        ("Übergang akzeptiert v1", verifier.accepts(v1, message: original, policy: .transition)),
        ("Übergang akzeptiert v2", verifier.accepts(v2, message: original, policy: .transition)),
        ("PQ-Pflicht weist v1 ab", !verifier.accepts(v1, message: original, policy: .postQuantumOnly)),
        ("PQ-Pflicht akzeptiert v2", verifier.accepts(v2, message: original, policy: .postQuantumOnly)),
        ("Geänderte Nachricht scheitert mit v1", !verifier.accepts(v1, message: changed, policy: .transition)),
        ("Geänderte Nachricht scheitert mit v2", !verifier.accepts(v2, message: changed, policy: .transition)),
        ("Fremder Schlüssel scheitert mit v1", !otherKeys.accepts(v1, message: original, policy: .transition)),
        ("Fremder Schlüssel scheitert mit v2", !otherKeys.accepts(v2, message: original, policy: .transition)),
        ("Umdeklarierte Version scheitert", !verifier.accepts(SignatureRecord(version: 2, signature: v1.signature),
                                                            message: original, policy: .postQuantumOnly)),
        ("Unbekannte Version scheitert", !verifier.accepts(SignatureRecord(version: 3, signature: v2.signature),
                                                          message: original, policy: .transition)),
    ]
    for (name, passed) in checks {
        print("\(passed ? "OK" : "FEHLER") · \(name)")
    }
    guard checks.allSatisfy({ $0.1 }) else { exit(1) }
    print("\(checks.count) Prüfungen bestanden.")
}

if #available(macOS 26, *) {
    do {
        try runAcceptanceChecks()
    } catch {
        FileHandle.standardError.write(Data("CryptoKit konnte die Testsignaturen nicht erzeugen.\n".utf8))
        exit(2)
    }
} else {
    FileHandle.standardError.write(Data("ML-DSA-65 in CryptoKit benötigt macOS 26 oder neuer.\n".utf8))
    exit(2)
}
