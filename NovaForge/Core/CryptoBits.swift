import Foundation
import CryptoKit

/// The few primitives pairing needs, on CryptoKit. Port of crypto.py.
enum Crypto {
    struct AuthFailed: Error {}

    static func sha512(_ parts: Data...) -> Data {
        var h = SHA512()
        for p in parts { h.update(data: p) }
        return Data(h.finalize())
    }

    static func sha256(_ parts: Data...) -> Data {
        var h = SHA256()
        for p in parts { h.update(data: p) }
        return Data(h.finalize())
    }

    static func hmacSHA256(key: Data, _ message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }

    static func hkdfSHA512(ikm: Data, salt: Data, info: Data, length: Int = 32) -> Data {
        let key = HKDF<SHA512>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: info, outputByteCount: length)
        return key.withUnsafeBytes { Data($0) }
    }

    /// 12-byte nonce; returns ciphertext + 16-byte tag.
    static func chachaSeal(key: Data, nonce: Data, plain: Data) throws -> Data {
        let box = try ChaChaPoly.seal(plain, using: SymmetricKey(data: key), nonce: ChaChaPoly.Nonce(data: nonce))
        return box.ciphertext + box.tag
    }

    static func chachaOpen(key: Data, nonce: Data, sealed: Data) throws -> Data {
        guard sealed.count >= 16 else { throw AuthFailed() }
        let ct = sealed.prefix(sealed.count - 16), tag = sealed.suffix(16)
        do {
            let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce), ciphertext: ct, tag: tag)
            return try ChaChaPoly.open(box, using: SymmetricKey(data: key))
        } catch { throw AuthFailed() }
    }

    static func ed25519Public(seed: Data) -> Data {
        (try? Curve25519.Signing.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation) ?? Data()
    }

    static func ed25519Sign(seed: Data, message: Data) -> Data {
        guard let k = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed),
              let sig = try? k.signature(for: message) else { return Data() }
        return Data(sig)
    }

    static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) { diff |= x ^ y }
        return diff == 0
    }

    static func randomBytes(_ n: Int) -> Data {
        var d = Data(count: n)
        let ok = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, n, $0.baseAddress!) }
        precondition(ok == errSecSuccess)
        return d
    }
}
