import Foundation
import Security

/// The RSA-2048 key our development certificate is made for. Kept in the Keychain as PKCS#1 DER.
enum SigningKey {
    private static let account = "signing-key-pkcs1"
    struct KeyError: Error, LocalizedError { let message: String; var errorDescription: String? { message } }

    static func load() -> SecKey? {
        guard let der = KeychainStore.load(account: account) else { return nil }
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate]
        return SecKeyCreateWithData(der as CFData, attrs as CFDictionary, nil)
    }

    static func loadOrCreate() throws -> SecKey {
        if let k = load() { return k }
        Diagnostics.logApple("portal: generating a 2048-bit signing key")
        var err: Unmanaged<CFError>?
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &err), let der = SecKeyCopyExternalRepresentation(key, nil) as Data? else {
            throw KeyError(message: "cannot make a signing key: \(err?.takeRetainedValue().localizedDescription ?? "?")")
        }
        KeychainStore.save(der, account: account)
        return key
    }

    /// RSAPublicKey DER (what a certificate's SubjectPublicKeyInfo wraps).
    static func publicPKCS1(_ key: SecKey) -> Data {
        guard let pub = SecKeyCopyPublicKey(key), let d = SecKeyCopyExternalRepresentation(pub, nil) as Data? else { return Data() }
        return d
    }

    static func signSHA256(_ key: SecKey, _ data: Data) throws -> Data {
        var err: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, data as CFData, &err) as Data? else {
            throw KeyError(message: "signing failed: \(err?.takeRetainedValue().localizedDescription ?? "?")")
        }
        return sig
    }

    static func privatePKCS1(_ key: SecKey) -> Data { (SecKeyCopyExternalRepresentation(key, nil) as Data?) ?? Data() }

    /// PKCS#10 request (PEM).
    static func buildCSR(_ key: SecKey) throws -> String {
        func rdn(_ o: String, _ v: Data) -> Data { DER.setOf(DER.seq(DER.oid(o), v)) }
        let subject = DER.seq(rdn("2.5.4.6", DER.printable("US")), rdn("2.5.4.10", DER.utf8("NovaForge")), rdn("2.5.4.3", DER.utf8("NovaForge")))
        let spki = DER.seq(DER.seq(DER.oid("1.2.840.113549.1.1.1"), DER.null), DER.bits(publicPKCS1(key)))
        let info = DER.seq(DER.integer(0), subject, spki, DER.ctx(0, Data()))
        let signature = try signSHA256(key, info)
        let csr = DER.seq(info, DER.seq(DER.oid("1.2.840.113549.1.1.11"), DER.null), DER.bits(signature))
        let b64 = csr.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE REQUEST-----\n\(b64)\n-----END CERTIFICATE REQUEST-----\n"
    }
}
