import CommonCrypto
import CryptoKit
import Foundation
import Security

/// Crypto the original crypto.py did with a third-party package and
/// CryptoKit does not cover: AES-CBC (no padding), PBKDF2, RSA key
/// generation / loading / signing, plus small helpers (random bytes,
/// HMAC-SHA256, hex digest) and the PKCS#10 CSR builder.
public enum CryptoMore {
    public struct CryptoMoreError: Error, CustomStringConvertible {
        public let message: String
        init(_ message: String) {
            self.message = message
        }
        public var description: String { message }
    }

    // MARK: - Random / HMAC / hex

    public static func randomData(count: Int) -> Data {
        precondition(count >= 0, "CryptoMore.randomData: negative count")
        if count == 0 { return Data() }
        var bytes: [UInt8] = [UInt8](repeating: 0, count: count)
        let status: OSStatus = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        if status != errSecSuccess {
            var generator: SystemRandomNumberGenerator = SystemRandomNumberGenerator()
            var i: Int = 0
            while i < count {
                bytes[i] = UInt8.random(in: 0...255, using: &generator)
                i += 1
            }
        }
        return Data(bytes)
    }

    public static func hmacSHA256(key: Data, data: Data) -> Data {
        let code: HashedAuthenticationCode<SHA256> =
            HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
        return Data(code)
    }

    public static func sha256Hex(_ data: Data) -> String {
        let digest: [UInt8] = [UInt8](CryptoHelpers.sha256(data))
        var out: String = ""
        out.reserveCapacity(digest.count * 2)
        for byte in digest {
            out += String(format: "%02x", Int(byte))
        }
        return out
    }

    // MARK: - PBKDF2 (CommonCrypto)

    public static func pbkdf2SHA256(password: Data, salt: Data,
                                    iterations: Int, length: Int) throws -> Data {
        guard iterations > 0, length > 0 else {
            throw CryptoMoreError("PBKDF2 needs positive iterations and length")
        }
        // Storage is padded to at least one byte so the buffer pointers
        // below are never nil; the lengths passed are the real ones, so
        // empty password/salt still derive as empty.
        var passwordBytes: [CChar] =
            [CChar](repeating: 0, count: max(1, password.count))
        let passwordRaw: [UInt8] = [UInt8](password)
        var i: Int = 0
        while i < passwordRaw.count {
            passwordBytes[i] = CChar(bitPattern: passwordRaw[i])
            i += 1
        }
        var saltBytes: [UInt8] = [UInt8](salt)
        if saltBytes.isEmpty { saltBytes = [0] }
        var derived: [UInt8] = [UInt8](repeating: 0, count: length)

        let status: Int32 = passwordBytes.withUnsafeBufferPointer {
            (passwordBuffer: UnsafeBufferPointer<CChar>) -> Int32 in
            saltBytes.withUnsafeBufferPointer {
                (saltBuffer: UnsafeBufferPointer<UInt8>) -> Int32 in
                derived.withUnsafeMutableBufferPointer {
                    (derivedBuffer: inout UnsafeMutableBufferPointer<UInt8>) -> Int32 in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBuffer.baseAddress, password.count,
                        saltBuffer.baseAddress, salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(iterations),
                        derivedBuffer.baseAddress, length)
                }
            }
        }
        guard status == kCCSuccess else {
            throw CryptoMoreError("PBKDF2 failed (status \(status))")
        }
        return Data(derived)
    }

    // MARK: - AES-CBC, no padding (CommonCrypto)

    /// AES-CBC without padding, matching the original crypto.py
    /// `aes_cbc`: `data` must be a whole number of 16-byte blocks
    /// (pad first with CryptoHelpers.pkcs7Pad if needed).
    public static func aesCBC(key: Data, iv: Data, data: Data,
                              encrypt: Bool) throws -> Data {
        guard key.count == 16 || key.count == 24 || key.count == 32 else {
            throw CryptoMoreError("AES-CBC key must be 16, 24 or 32 bytes")
        }
        guard iv.count == 16 else {
            throw CryptoMoreError("AES-CBC IV must be 16 bytes")
        }
        guard data.count % 16 == 0 else {
            throw CryptoMoreError("AES-CBC data must be whole 16-byte blocks")
        }
        if data.isEmpty { return Data() }

        var output: [UInt8] = [UInt8](repeating: 0, count: data.count)
        var moved: Int = 0
        let operation: CCOperation = encrypt
            ? CCOperation(kCCEncrypt)
            : CCOperation(kCCDecrypt)
        // kCCAlgorithmAES128 is the AES algorithm constant; the key
        // length selects AES-128/192/256. Options 0 = CBC, no padding.
        let status: CCCryptorStatus = key.withUnsafeBytes {
            (keyBuffer: UnsafeRawBufferPointer) -> CCCryptorStatus in
            iv.withUnsafeBytes {
                (ivBuffer: UnsafeRawBufferPointer) -> CCCryptorStatus in
                data.withUnsafeBytes {
                    (dataBuffer: UnsafeRawBufferPointer) -> CCCryptorStatus in
                    output.withUnsafeMutableBufferPointer {
                        (outputBuffer: inout UnsafeMutableBufferPointer<UInt8>) -> CCCryptorStatus in
                        CCCrypt(operation,
                                CCAlgorithm(kCCAlgorithmAES128),
                                CCOptions(0),
                                keyBuffer.baseAddress, key.count,
                                ivBuffer.baseAddress,
                                dataBuffer.baseAddress, data.count,
                                outputBuffer.baseAddress.map { UnsafeMutableRawPointer($0) }, outputBuffer.count,
                                &moved)
                    }
                }
            }
        }
        guard status == kCCSuccess, moved == data.count else {
            throw CryptoMoreError("AES-CBC failed (status \(status))")
        }
        return Data(output)
    }

    // MARK: - RSA (Security framework)

    static func externalRepresentation(of key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>? = nil
        guard let data: CFData = SecKeyCopyExternalRepresentation(key, &error) else {
            throw CryptoMoreError(
                "could not export RSA key: \(message(for: error))")
        }
        return data as Data
    }

    /// Consumes the `Unmanaged<CFError>` (takeRetainedValue) and renders it.
    static func message(for error: Unmanaged<CFError>?) -> String {
        guard let retained: CFError = error?.takeRetainedValue() else {
            return "unknown error"
        }
        return CFErrorCopyDescription(retained) as String
    }

    public static func rsaGenerate(bits: Int = 2048) throws -> RSAKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: bits,
        ]
        var error: Unmanaged<CFError>? = nil
        guard let key: SecKey =
                SecKeyCreateRandomKey(attributes as CFDictionary, &error)
        else {
            throw CryptoMoreError(
                "RSA key generation failed: \(message(for: error))")
        }
        return RSAKey(secKey: key)
    }

    /// Loads a PKCS#1 RSA private key DER (the form
    /// `RSAKey.externalRepresentation()` produces), 2048-bit.
    public static func rsaLoad(externalRepresentation data: Data) throws -> RSAKey {
        let attributes: [String: Any] = [
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        var error: Unmanaged<CFError>? = nil
        guard let key: SecKey =
                SecKeyCreateWithData(data as CFData,
                                     attributes as CFDictionary, &error)
        else {
            throw CryptoMoreError(
                "RSA key load failed: \(message(for: error))")
        }
        return RSAKey(secKey: key)
    }

    // MARK: - PKCS#10 CSR

    /// Certificate signing request, PEM. Same structure as the original
    /// portal build_csr, with subject C=US, O=NovaForge, CN=NovaForge.
    public static func buildCSR(key: RSAKey) throws -> String {
        func rdn(_ oid: String, _ value: Data) -> Data {
            DERKit.setOf([DERKit.sequence([DERKit.oid(oid), value])])
        }
        let subject: Data = DERKit.sequence([
            rdn("2.5.4.6", DERKit.printable("US")),
            rdn("2.5.4.10", DERKit.utf8("NovaForge")),
            rdn("2.5.4.3", DERKit.utf8("NovaForge")),
        ])
        let spki: Data = DERKit.sequence([
            DERKit.sequence([DERKit.oid("1.2.840.113549.1.1.1"), DERKit.null()]),
            DERKit.bits(try key.publicKeyPKCS1()),
        ])
        // CertificationRequestInfo: version 0, subject, SPKI, no attributes.
        let info: Data = DERKit.sequence([
            DERKit.integer(0),
            subject,
            spki,
            DERKit.context(0, content: Data()),
        ])
        let signature: Data = try key.signSHA256(info)
        let csr: Data = DERKit.sequence([
            info,
            DERKit.sequence([DERKit.oid("1.2.840.113549.1.1.11"), DERKit.null()]),
            DERKit.bits(signature),
        ])
        let base64: String = csr.base64EncodedString()
        var lines: [String] = []
        var index: String.Index = base64.startIndex
        while index < base64.endIndex {
            let next: String.Index =
                base64.index(index, offsetBy: 64, limitedBy: base64.endIndex)
                ?? base64.endIndex
            lines.append(String(base64[index..<next]))
            index = next
        }
        return "-----BEGIN CERTIFICATE REQUEST-----\n"
            + lines.joined(separator: "\n")
            + "\n-----END CERTIFICATE REQUEST-----\n"
    }
}

/// RSA private key (Security framework), 2048-bit unless generated
/// otherwise. Top-level so signing code can name the type directly.
public struct RSAKey {
    public let secKey: SecKey

    /// PKCS#1 RSAPublicKey DER (what a certificate's
    /// SubjectPublicKeyInfo wraps).
    public func publicKeyPKCS1() throws -> Data {
        guard let publicKey: SecKey = SecKeyCopyPublicKey(secKey) else {
            throw CryptoMore.CryptoMoreError("could not copy RSA public key")
        }
        return try CryptoMore.externalRepresentation(of: publicKey)
    }

    /// PKCS#1 private key DER, reloadable with `rsaLoad`.
    /// (Not PKCS#8: Security exports RSA private keys as PKCS#1.)
    public func externalRepresentation() throws -> Data {
        try CryptoMore.externalRepresentation(of: secKey)
    }

    /// RSASSA-PKCS1-v1_5 with SHA-256, as the original
    /// crypto.py `rsa_sign_sha256`.
    public func signSHA256(_ data: Data) throws -> Data {
        let algorithm: SecKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA256
        guard SecKeyIsAlgorithmSupported(secKey, .sign, algorithm) else {
            throw CryptoMore.CryptoMoreError("RSA SHA-256 signing not supported for this key")
        }
        var error: Unmanaged<CFError>? = nil
        guard let signature: CFData =
                SecKeyCreateSignature(secKey, algorithm, data as CFData, &error)
        else {
            throw CryptoMore.CryptoMoreError(
                "RSA signing failed: \(CryptoMore.message(for: error))")
        }
        return signature as Data
    }
}
