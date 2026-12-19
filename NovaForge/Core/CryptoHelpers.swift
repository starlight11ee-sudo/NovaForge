import CryptoKit
import Foundation

/// CryptoKit-based helpers.
/// Port of: crypto.py (subset)
/// AES-CBC, PBKDF2, HMAC and RSA live in CryptoMore.swift
/// (CommonCrypto + Security framework).
public enum CryptoHelpers {
    public enum CryptoError: Error, CustomStringConvertible {
        case authenticationFailed
        case badPadding
        case badKeyLength
        public var description: String {
            switch self {
            case .authenticationFailed: return "authentication failed"
            case .badPadding: return "bad padding"
            case .badKeyLength: return "bad key length"
            }
        }
    }

    public static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    public static func hkdfSHA256(ikm: Data, salt: Data, info: Data,
                                  length: Int = 32) -> Data {
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: salt, info: info, outputByteCount: length)
        return key.withUnsafeBytes { Data($0) }
    }

    public static func hkdfSHA512(ikm: Data, salt: Data, info: Data,
                                  length: Int = 32) -> Data {
        let key = HKDF<SHA512>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: salt, info: info, outputByteCount: length)
        return key.withUnsafeBytes { Data($0) }
    }

    // MARK: - PKCS#7 padding

    public static func pkcs7Pad(_ data: Data, block: Int = 16) -> Data {
        let n = block - data.count % block
        return data + Data(repeating: UInt8(n), count: n)
    }

    public static func pkcs7Unpad(_ data: Data, block: Int = 16) throws -> Data {
        guard let last = data.last else { throw CryptoError.badPadding }
        let n = Int(last)
        guard n >= 1, n <= block, data.count >= n,
              data.suffix(n).allSatisfy({ $0 == last }) else {
            throw CryptoError.badPadding
        }
        return data.dropLast(n)
    }

    // MARK: - ChaCha20-Poly1305 (sealed = ciphertext + 16-byte tag, as in Python)

    public static func chachaSeal(key: Data, nonce: Data, plaintext: Data,
                                  aad: Data = Data()) throws -> Data {
        guard key.count == 32, nonce.count == 12 else {
            throw CryptoError.badKeyLength
        }
        let sealed = try ChaChaPoly.seal(
            plaintext,
            using: SymmetricKey(data: key),
            nonce: ChaChaPoly.Nonce(data: nonce),
            authenticating: aad)
        return sealed.ciphertext + sealed.tag
    }

    public static func chachaOpen(key: Data, nonce: Data, sealed: Data,
                                  aad: Data = Data()) throws -> Data {
        guard key.count == 32, nonce.count == 12 else {
            throw CryptoError.badKeyLength
        }
        guard sealed.count >= 16 else { throw CryptoError.authenticationFailed }
        do {
            let box = try ChaChaPoly.SealedBox(
                nonce: ChaChaPoly.Nonce(data: nonce),
                ciphertext: sealed.dropLast(16),
                tag: sealed.suffix(16))
            return try ChaChaPoly.open(box, using: SymmetricKey(data: key),
                                       authenticating: aad)
        } catch {
            throw CryptoError.authenticationFailed
        }
    }

    // MARK: - AES-GCM (sealed = ciphertext + 16-byte tag)

    public static func aesGCMSeal(key: Data, nonce: Data, plaintext: Data,
                                  aad: Data = Data()) throws -> Data {
        let sealed = try AES.GCM.seal(
            plaintext,
            using: SymmetricKey(data: key),
            nonce: AES.GCM.Nonce(data: nonce),
            authenticating: aad)
        return sealed.ciphertext + sealed.tag
    }

    public static func aesGCMOpen(key: Data, nonce: Data, sealed: Data,
                                  aad: Data = Data()) throws -> Data {
        guard sealed.count >= 16 else { throw CryptoError.authenticationFailed }
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: nonce),
                ciphertext: sealed.dropLast(16),
                tag: sealed.suffix(16))
            return try AES.GCM.open(box, using: SymmetricKey(data: key),
                                    authenticating: aad)
        } catch {
            throw CryptoError.authenticationFailed
        }
    }

    // MARK: - Ed25519

    public static func ed25519PublicKey(seed: Data) throws -> Data {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        return key.publicKey.rawRepresentation
    }

    public static func ed25519Sign(seed: Data, message: Data) throws -> Data {
        guard seed.count == 32 else { throw CryptoError.badKeyLength }
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        return try key.signature(for: message)
    }

    // MARK: - X25519

    public struct X25519KeyPair {
        public let privateKey: Curve25519.KeyAgreement.PrivateKey
        public var publicKey: Data { privateKey.publicKey.rawRepresentation }
    }

    public static func x25519Pair() -> X25519KeyPair {
        X25519KeyPair(privateKey: Curve25519.KeyAgreement.PrivateKey())
    }

    public static func x25519PrivateKey(raw: Data) throws -> Curve25519.KeyAgreement.PrivateKey {
        try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw)
    }

    public static func x25519Shared(privateKey: Curve25519.KeyAgreement.PrivateKey,
                                    peerPublic: Data) throws -> Data {
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublic)
        let secret = try privateKey.sharedSecretFromKeyAgreement(with: peer)
        return secret.withUnsafeBytes { Data($0) }
    }
}
