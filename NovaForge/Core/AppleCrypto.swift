import Foundation
import CommonCrypto

/// PBKDF2, AES-CBC and AES-GCM with a 16-byte IV (CryptoKit's GCM takes 12), as GrandSlam needs.
/// The GCM here was checked against Python's AESGCM for 0…200-byte messages and a 16-byte nonce.
enum AppleCrypto {
    static func pbkdf2SHA256(password: Data, salt: Data, iterations: Int, length: Int = 32) -> Data? {
        var out = Data(count: length)
        let rc: Int32 = out.withUnsafeMutableBytes { o in
            password.withUnsafeBytes { p in
                salt.withUnsafeBytes { s in
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                                         p.bindMemory(to: Int8.self).baseAddress, password.count,
                                         s.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                         CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations),
                                         o.bindMemory(to: UInt8.self).baseAddress, length)
                }
            }
        }
        return rc == Int32(kCCSuccess) ? out : nil
    }

    private static func crypt(_ op: Int, options: Int, key: Data, iv: Data?, _ data: Data) -> Data? {
        var out = Data(count: data.count + 16)
        var moved = 0
        let cap = out.count
        let rc: Int32 = out.withUnsafeMutableBytes { o in
            data.withUnsafeBytes { d in
                key.withUnsafeBytes { k in
                    (iv ?? Data()).withUnsafeBytes { v in
                        CCCrypt(CCOperation(op), CCAlgorithm(kCCAlgorithmAES), CCOptions(options),
                                k.baseAddress, key.count, iv == nil ? nil : v.baseAddress,
                                d.baseAddress, data.count, o.baseAddress, cap, &moved)
                    }
                }
            }
        }
        guard rc == Int32(kCCSuccess) else { return nil }
        return out.prefix(moved)
    }

    /// AES-CBC without padding.
    static func cbcDecrypt(key: Data, iv: Data, _ data: Data) -> Data? {
        guard data.count % 16 == 0, !data.isEmpty else { return nil }
        return crypt(kCCDecrypt, options: 0, key: key, iv: iv, data)
    }

    static func pkcs7Unpad(_ d: Data) -> Data? {
        guard let n = d.last, n >= 1, n <= 16, d.count >= Int(n), d.suffix(Int(n)).allSatisfy({ $0 == n }) else { return nil }
        return d.dropLast(Int(n))
    }

    private static func aesBlock(_ key: Data, _ block: Data) -> Data {
        crypt(kCCEncrypt, options: kCCOptionECBMode, key: key, iv: nil, block) ?? Data(count: 16)
    }

    // MARK: GCM

    private struct Block { var hi: UInt64; var lo: UInt64 }

    private static func block(_ b: Data) -> Block {
        var hi: UInt64 = 0, lo: UInt64 = 0
        let bytes = [UInt8](b) + [UInt8](repeating: 0, count: max(0, 16 - b.count))
        for i in 0..<8 { hi = (hi << 8) | UInt64(bytes[i]); lo = (lo << 8) | UInt64(bytes[8 + i]) }
        return Block(hi: hi, lo: lo)
    }

    private static func bytes(_ b: Block) -> Data {
        var out = [UInt8]()
        for i in 0..<8 { out.append(UInt8((b.hi >> UInt64(56 - 8 * i)) & 0xFF)) }
        for i in 0..<8 { out.append(UInt8((b.lo >> UInt64(56 - 8 * i)) & 0xFF)) }
        return Data(out)
    }

    private static func gmul(_ x: Block, _ y: Block) -> Block {
        var z = Block(hi: 0, lo: 0); var v = y
        for i in 0..<128 {
            let bit = i < 64 ? (x.hi >> UInt64(63 - i)) & 1 : (x.lo >> UInt64(127 - i)) & 1
            if bit == 1 { z.hi ^= v.hi; z.lo ^= v.lo }
            let lsb = v.lo & 1
            v.lo = (v.lo >> 1) | (v.hi << 63); v.hi >>= 1
            if lsb == 1 { v.hi ^= 0xE100_0000_0000_0000 }
        }
        return z
    }

    private static func ghash(_ h: Block, _ data: Data) -> Block {
        var y = Block(hi: 0, lo: 0)
        var i = data.startIndex
        while i < data.endIndex {
            let end = min(i + 16, data.endIndex)
            let b = block(Data(data[i..<end]))
            y = gmul(Block(hi: y.hi ^ b.hi, lo: y.lo ^ b.lo), h)
            i = end
        }
        return y
    }

    private static func pad16(_ d: Data) -> Data { d + Data(count: (16 - d.count % 16) % 16) }
    private static func be64(_ v: UInt64) -> Data { Data((0..<8).map { UInt8((v >> UInt64(56 - 8 * $0)) & 0xFF) }) }

    /// `sealed` is ciphertext + 16-byte tag. nil when it does not authenticate.
    static func gcmOpen(key: Data, nonce: Data, sealed: Data, aad: Data) -> Data? {
        guard sealed.count >= 16, !nonce.isEmpty else { return nil }
        let ct = Data(sealed.prefix(sealed.count - 16)), tag = Data(sealed.suffix(16))
        let h = block(aesBlock(key, Data(count: 16)))
        let j0: Data
        if nonce.count == 12 { j0 = nonce + Data([0, 0, 0, 1]) }
        else { j0 = bytes(ghash(h, pad16(nonce) + Data(count: 8) + be64(UInt64(nonce.count) * 8))) }
        let s = bytes(ghash(h, pad16(aad) + pad16(ct) + be64(UInt64(aad.count) * 8) + be64(UInt64(ct.count) * 8)))
        let expect = Data(zip(aesBlock(key, j0), s).map { $0 ^ $1 })
        guard Crypto.constantTimeEqual(expect, tag) else { return nil }

        var out = Data(); var ctr = [UInt8](j0)
        var i = 0
        while i < ct.count {
            var c = UInt32(ctr[12]) << 24 | UInt32(ctr[13]) << 16 | UInt32(ctr[14]) << 8 | UInt32(ctr[15])
            c = c &+ 1
            ctr[12] = UInt8(c >> 24); ctr[13] = UInt8((c >> 16) & 0xFF); ctr[14] = UInt8((c >> 8) & 0xFF); ctr[15] = UInt8(c & 0xFF)
            let ks = aesBlock(key, Data(ctr))
            let chunk = ct[ct.startIndex + i ..< min(ct.startIndex + i + 16, ct.endIndex)]
            out.append(contentsOf: zip(chunk, ks).map { $0 ^ $1 })
            i += 16
        }
        return out
    }
}
