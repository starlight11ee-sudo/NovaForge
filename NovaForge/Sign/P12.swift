import CommonCrypto
import CryptoKit
import Foundation

/// PKCS#12 (RFC 7292) for the certificate AltStore-family apps sign with:
/// they read `ALTCertificate.p12` from their bundle (with
/// `ALTCertificateID` in Info.plist naming the certificate) and open it
/// with the certificate's portal machine identifier as the password;
/// without it they ask Apple for a new certificate or to revoke one.
/// The key bag uses PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC), the MAC
/// HMAC-SHA256, as current OpenSSL and Apple's Security framework write
/// them. `open` reads such a file back (certificate import).
/// Port of: the original sign/p12.py
///
/// Key form: the original encrypted a PKCS#8 private key, and so does
/// `make` (it wraps the PKCS#1 key `RSAKey` exports). `open` unwraps
/// PKCS#8 back to PKCS#1, so the returned `keyDER` loads directly with
/// `CryptoMore.rsaLoad(externalRepresentation:)`.

public struct P12Error: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) {
        self.message = message
    }
    public var description: String { message }
}

public enum P12 {
    private static let iterations: Int = 2048
    private static let dataOID: String = "1.2.840.113549.1.7.1"
    private static let encryptedDataOID: String = "1.2.840.113549.1.7.6"
    private static let keyBagOID: String = "1.2.840.113549.1.12.10.1.1"
    private static let shroudedKeyBagOID: String = "1.2.840.113549.1.12.10.1.2"
    private static let certBagOID: String = "1.2.840.113549.1.12.10.1.3"

    private static var oldEncryption: P12Error {
        P12Error("This .p12 uses an older encryption NovaForge cannot open. "
            + "Export the certificate from NovaForge and import that file.")
    }
    private static var notP12: P12Error {
        P12Error("not a .p12 file NovaForge can read")
    }

    // MARK: - Making a .p12

    /// The certificate (DER) and its key as a .p12 protected by `password`,
    /// with `name` as the friendly name of both bags.
    public static func make(certDER: Data, key: RSAKey, password: String,
                            name: String) throws -> Data {
        let attrs: Data = attributes(
            localKeyID: Data(Insecure.SHA1.hash(data: certDER)), name: name)
        let certBag: Data = DERKit.sequence([
            DERKit.oid(certBagOID),
            DERKit.context(0, content: DERKit.sequence([
                DERKit.oid("1.2.840.113549.1.9.22.1"),
                DERKit.context(0, content: DERKit.octets(certDER)),
            ])),
            attrs,
        ])
        let salt: Data = CryptoMore.randomData(count: 16)
        let iv: Data = CryptoMore.randomData(count: 16)
        let aesKey: Data = try CryptoMore.pbkdf2SHA256(
            password: Data(password.utf8), salt: salt,
            iterations: iterations, length: 32)
        let pkcs8: Data = pkcs8Wrap(pkcs1: try key.externalRepresentation())
        let sealed: Data = try CryptoMore.aesCBC(
            key: aesKey, iv: iv,
            data: CryptoHelpers.pkcs7Pad(pkcs8), encrypt: true)
        let pbes2: Data = DERKit.sequence([
            DERKit.oid("1.2.840.113549.1.5.13"),
            DERKit.sequence([
                DERKit.sequence([
                    DERKit.oid("1.2.840.113549.1.5.12"),
                    DERKit.sequence([
                        DERKit.octets(salt),
                        DERKit.integer(UInt64(iterations)),
                        DERKit.sequence([DERKit.oid("1.2.840.113549.2.9"),
                                      DERKit.null()]),
                    ]),
                ]),
                DERKit.sequence([DERKit.oid("2.16.840.1.101.3.4.1.42"),
                              DERKit.octets(iv)]),
            ]),
        ])
        let keyBag: Data = DERKit.sequence([
            DERKit.oid(shroudedKeyBagOID),
            DERKit.context(0, content: DERKit.sequence([pbes2, DERKit.octets(sealed)])),
            attrs,
        ])
        let authSafe: Data = DERKit.sequence([
            contentInfoData(DERKit.sequence([certBag])),
            contentInfoData(DERKit.sequence([keyBag])),
        ])
        let macSalt: Data = CryptoMore.randomData(count: 16)
        let macKey: Data = pkcs12KDF(password: password, salt: macSalt,
                                     id: 3, iterations: iterations, length: 32)
        let digest: Data = CryptoMore.hmacSHA256(key: macKey, data: authSafe)
        let macData: Data = DERKit.sequence([
            DERKit.sequence([
                DERKit.sequence([DERKit.oid("2.16.840.1.101.3.4.2.1"), DERKit.null()]),
                DERKit.octets(digest),
            ]),
            DERKit.octets(macSalt),
            DERKit.integer(UInt64(iterations)),
        ])
        return DERKit.sequence([
            DERKit.integer(3),
            contentInfoData(authSafe),
            macData,
        ])
    }

    /// PKCS#1 RSAPrivateKey wrapped as PKCS#8 PrivateKeyInfo.
    private static func pkcs8Wrap(pkcs1: Data) -> Data {
        DERKit.sequence([
            DERKit.integer(0),
            DERKit.sequence([DERKit.oid("1.2.840.113549.1.1.1"), DERKit.null()]),
            DERKit.octets(pkcs1),
        ])
    }

    private static func contentInfoData(_ content: Data) -> Data {
        DERKit.sequence([DERKit.oid(dataOID),
                      DERKit.context(0, content: DERKit.octets(content))])
    }

    private static func attributes(localKeyID: Data, name: String) -> Data {
        // Order as the original wrote it (friendly name, then local key id).
        DERKit.setOf([
            DERKit.sequence([
                DERKit.oid("1.2.840.113549.1.9.20"),
                DERKit.setOf([DERKit.tlv(tag: 0x1e, content: bmpString(name))]),
            ]),
            DERKit.sequence([
                DERKit.oid("1.2.840.113549.1.9.21"),
                DERKit.setOf([DERKit.octets(localKeyID)]),
            ]),
        ])
    }

    /// UTF-16BE without a terminator (a BMPString's content).
    private static func bmpString(_ text: String) -> Data {
        var out: Data = Data()
        for unit in text.utf16 {
            out.append(UInt8(unit >> 8))
            out.append(UInt8(unit & 0xff))
        }
        return out
    }

    /// RFC 7292 appendix B.2 key derivation with SHA-256 (u = 32, v = 64).
    private static func pkcs12KDF(password: String, salt: Data, id: UInt8,
                                  iterations: Int, length: Int) -> Data {
        let v: Int = 64
        func fill(_ source: Data) -> [UInt8] {
            if source.isEmpty { return [] }
            let bytes: [UInt8] = [UInt8](source)
            let size: Int = v * ((bytes.count + v - 1) / v)
            var out: [UInt8] = []
            out.reserveCapacity(size)
            while out.count < size {
                out.append(contentsOf: bytes)
            }
            return Array(out.prefix(size))
        }
        var material: [UInt8] = fill(salt)
            + fill(bmpString(password) + Data([0, 0]))
        var out: Data = Data()
        while out.count < length {
            var input: Data = Data([UInt8](repeating: id, count: v))
            input.append(Data(material))
            var a: Data = CryptoHelpers.sha256(input)
            var round: Int = 1
            while round < iterations {
                a = CryptoHelpers.sha256(a)
                round += 1
            }
            // B: the digest repeated to v bytes; each v-byte block of the
            // material then has B + 1 added to it as a big integer.
            let digest: [UInt8] = [UInt8](a)
            var b: [UInt8] = []
            while b.count < v {
                b.append(contentsOf: digest)
            }
            b = Array(b.prefix(v))
            var at: Int = 0
            while at < material.count {
                var carry: Int = 1
                var i: Int = v - 1
                while i >= 0 {
                    let sum: Int = Int(material[at + i]) + Int(b[i]) + carry
                    material[at + i] = UInt8(sum & 0xff)
                    carry = sum >> 8
                    i -= 1
                }
                at += v
            }
            out.append(a.prefix(length - out.count))
        }
        return out
    }

    // MARK: - Opening a .p12

    /// The certificate DER and the RSA private key (PKCS#1 DER, loadable
    /// with `CryptoMore.rsaLoad`) a .p12 holds. PBES2 encryption only,
    /// as NovaForge, OpenSSL 3 and current Apple tools write it. The MAC
    /// is not verified, as in the original; a wrong password surfaces
    /// when a bag fails to decrypt or the key does not match.
    public static func open(_ data: Data, password: String) throws
        -> (certDER: Data, keyDER: Data) {
        do {
            return try openInner(data, password: password)
        } catch let error as P12Error {
            throw error
        } catch {
            throw notP12
        }
    }

    private static func openInner(_ data: Data, password: String) throws
        -> (certDER: Data, keyDER: Data) {
        let pfx: [DERKit.TLV] = try parts(first(data))
        if pfx.count < 2 { throw notP12 }
        let authSafe: Data = try dataContent(parts(pfx[1]))
        var certs: [Data] = []
        var keys: [Data] = []
        for infoTLV in try parts(first(authSafe)) {
            let info: [DERKit.TLV] = try parts(infoTLV)
            let bags: Data
            if let firstInfo: DERKit.TLV = info.first,
               isOID(firstInfo, encryptedDataOID) {
                // [0] { EncryptedData { version,
                //   { type, algorithm, [0] IMPLICIT content } } }
                if info.count < 2 { throw oldEncryption }
                let encrypted: [DERKit.TLV] = try parts(first(info[1].content))
                if encrypted.count < 2 { throw oldEncryption }
                let content: [DERKit.TLV] = try parts(encrypted[1])
                if content.count < 3 || content[2].tag != 0x80 {
                    throw oldEncryption
                }
                bags = try decrypt(algorithm: content[1],
                                   data: content[2].content,
                                   password: password)
            } else {
                bags = try dataContent(info)
            }
            for bagTLV in try parts(first(bags)) {
                let bag: [DERKit.TLV] = try parts(bagTLV)
                if bag.count < 2 { continue }
                let kind: DERKit.TLV = bag[0]
                let value: DERKit.TLV = try first(bag[1].content)
                if isOID(kind, certBagOID) {
                    let cert: [DERKit.TLV] = try parts(value)
                    if cert.count > 1 {
                        certs.append(try first(cert[1].content).content)
                    }
                } else if isOID(kind, keyBagOID) {
                    keys.append(value.raw)
                } else if isOID(kind, shroudedKeyBagOID) {
                    let shrouded: [DERKit.TLV] = try parts(value)
                    if shrouded.count < 2 { throw notP12 }
                    keys.append(try decrypt(algorithm: shrouded[0],
                                            data: shrouded[1].content,
                                            password: password))
                }
            }
        }
        if keys.isEmpty {
            throw P12Error("The .p12 holds no private key.")
        }
        guard let pkcs1: Data = pkcs1Key(from: keys[0]),
              let publicKey: Data = publicKeyPKCS1(fromPrivate: pkcs1)
        else {
            throw P12Error("Wrong password, or not an RSA key.")
        }
        for cert in certs {
            if let info: DERKit.CertInfo = try? DERKit.certInfo(der: cert),
               info.spki.range(of: publicKey) != nil {
                return (certDER: cert, keyDER: pkcs1)
            }
        }
        throw P12Error("The .p12 holds no certificate for its key.")
    }

    /// A private key as PKCS#1: unwraps PKCS#8, passes PKCS#1 through.
    /// Nil when the bytes are neither (a wrong password's garbage, an
    /// EC key, ...). PKCS#1 is SEQUENCE { version, n, e, d, ... } with
    /// at least the version and the two public integers; PKCS#8 is
    /// SEQUENCE { version, algorithm SEQUENCE, OCTET STRING }.
    private static func pkcs1Key(from data: Data) -> Data? {
        guard let top: DERKit.TLV = try? first(data), top.tag == 0x30,
              let children: [DERKit.TLV] = try? DERKit.children(of: top.content),
              children.count >= 3, children[0].tag == 0x02
        else { return nil }
        if children[1].tag == 0x30 {
            // PKCS#8: the algorithm must be rsaEncryption.
            guard children[2].tag == 0x04,
                  let algorithm: [DERKit.TLV] =
                    try? DERKit.children(of: children[1].content),
                  let oid: DERKit.TLV = algorithm.first,
                  isOID(oid, "1.2.840.113549.1.1.1")
            else { return nil }
            return pkcs1Key(from: children[2].content)
        }
        if children[1].tag == 0x02, children[2].tag == 0x02,
           children.count >= 9 {
            return top.raw
        }
        return nil
    }

    /// RSAPublicKey DER (SEQUENCE { n, e }) from a PKCS#1 private key.
    private static func publicKeyPKCS1(fromPrivate pkcs1: Data) -> Data? {
        guard let top: DERKit.TLV = try? first(pkcs1),
              let children: [DERKit.TLV] = try? DERKit.children(of: top.content),
              children.count >= 3
        else { return nil }
        return DERKit.sequence([children[1].raw, children[2].raw])
    }

    // MARK: - PBES2 decryption

    /// PBES2: PBKDF2 (HMAC-SHA1 or -SHA256) and AES-128/192/256-CBC.
    private static func decrypt(algorithm: DERKit.TLV, data: Data,
                                password: String) throws -> Data {
        let alg: [DERKit.TLV] = try parts(algorithm)
        if alg.count < 2 || !isOID(alg[0], "1.2.840.113549.1.5.13") {
            throw oldEncryption
        }
        let scheme: [DERKit.TLV] = try parts(alg[1])
        if scheme.count < 2 { throw oldEncryption }
        let kdf: [DERKit.TLV] = try parts(scheme[0])
        let enc: [DERKit.TLV] = try parts(scheme[1])
        if kdf.count < 2 || !isOID(kdf[0], "1.2.840.113549.1.5.12")
            || enc.count < 2 {
            throw oldEncryption
        }
        let params: [DERKit.TLV] = try parts(kdf[1])
        if params.count < 2 || params[0].tag != 0x04
            || params[1].tag != 0x02 || params[1].content.count > 4 {
            throw oldEncryption
        }
        let salt: Data = params[0].content
        var rounds: Int = 0
        for byte in params[1].content {
            rounds = (rounds << 8) | Int(byte)
        }
        if rounds <= 0 || rounds > (1 << 24) { throw oldEncryption }
        let prf: DERKit.TLV? = params.first(where: { $0.tag == 0x30 })
        let useSHA256: Bool
        if let prfTLV: DERKit.TLV = prf {
            let prfParts: [DERKit.TLV] = try parts(prfTLV)
            if let oid: DERKit.TLV = prfParts.first,
               isOID(oid, "1.2.840.113549.2.7") {
                useSHA256 = false
            } else if let oid: DERKit.TLV = prfParts.first,
                      isOID(oid, "1.2.840.113549.2.9") {
                useSHA256 = true
            } else {
                throw oldEncryption
            }
        } else {
            useSHA256 = false  // PBKDF2's default PRF is HMAC-SHA1.
        }
        let sizes: [(String, Int)] = [
            ("2.16.840.1.101.3.4.1.2", 16),
            ("2.16.840.1.101.3.4.1.22", 24),
            ("2.16.840.1.101.3.4.1.42", 32),
        ]
        var keySize: Int = 0
        for (oid, size) in sizes where isOID(enc[0], oid) {
            keySize = size
        }
        if keySize == 0 || enc[1].content.count != 16 || data.count % 16 != 0 {
            throw oldEncryption
        }
        let key: Data = try pbkdf2(password: Data(password.utf8), salt: salt,
                                   iterations: rounds, length: keySize,
                                   sha256: useSHA256)
        let plain: Data = try CryptoMore.aesCBC(
            key: key, iv: enc[1].content, data: data, encrypt: false)
        do {
            return try CryptoHelpers.pkcs7Unpad(plain)
        } catch {
            throw P12Error("Wrong password.")
        }
    }

    /// PBKDF2 with HMAC-SHA1 or HMAC-SHA256 (CommonCrypto).
    private static func pbkdf2(password: Data, salt: Data, iterations: Int,
                               length: Int, sha256: Bool) throws -> Data {
        // Storage is padded to at least one byte so the buffer pointers
        // below are never nil; the lengths passed are the real ones.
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
        let passwordCount: Int = password.count
        let saltCount: Int = salt.count
        let prf: CCPseudoRandomAlgorithm = CCPseudoRandomAlgorithm(
            sha256 ? kCCPRFHmacAlgSHA256 : kCCPRFHmacAlgSHA1)
        let status: Int32 = passwordBytes.withUnsafeBufferPointer {
            (passwordBuffer: UnsafeBufferPointer<CChar>) -> Int32 in
            saltBytes.withUnsafeBufferPointer {
                (saltBuffer: UnsafeBufferPointer<UInt8>) -> Int32 in
                derived.withUnsafeMutableBufferPointer {
                    (derivedBuffer: inout UnsafeMutableBufferPointer<UInt8>)
                        -> Int32 in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBuffer.baseAddress, passwordCount,
                        saltBuffer.baseAddress, saltCount,
                        prf, UInt32(iterations),
                        derivedBuffer.baseAddress, length)
                }
            }
        }
        guard status == kCCSuccess else {
            throw P12Error("key derivation failed (status \(status))")
        }
        return Data(derived)
    }

    // MARK: - DER walking

    private static func isOID(_ tlv: DERKit.TLV, _ dotted: String) -> Bool {
        tlv.raw == DERKit.oid(dotted)
    }

    /// The parts of a SEQUENCE (or of an explicit [n] wrapper).
    private static func parts(_ tlv: DERKit.TLV) throws -> [DERKit.TLV] {
        if tlv.tag & 0x20 == 0 { throw notP12 }
        return try DERKit.children(of: tlv.content)
    }

    private static func first(_ data: Data) throws -> DERKit.TLV {
        try DERKit.read(data).tlv
    }

    /// The content of a ContentInfo of type data: [0] { OCTET STRING }.
    private static func dataContent(_ info: [DERKit.TLV]) throws -> Data {
        if info.count >= 2, isOID(info[0], dataOID), info[1].tag == 0xa0 {
            let octets: DERKit.TLV = try first(info[1].content)
            if octets.tag == 0x04 {
                return octets.content
            }
        }
        throw notP12
    }
}
