import Foundation

/// BLAKE2s (RFC 7693), unkeyed and keyed, 16/32-byte digest.
/// Needed for the WireGuard Noise handshake; CryptoKit has no BLAKE2.
/// The Python version used hashlib.blake2s (wgloop.py).
public enum Blake2s {
    private static let iv: [UInt32] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]
    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
    ]

    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x >> n) | (x << (32 - n))
    }

    private static func load32(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | UInt32(bytes[offset + 1]) << 8
            | UInt32(bytes[offset + 2]) << 16
            | UInt32(bytes[offset + 3]) << 24
    }

    private static func compress(h: inout [UInt32], block: [UInt8],
                                 counter: UInt64, isLast: Bool) {
        var m = [UInt32](repeating: 0, count: 16)
        for i in 0..<16 { m[i] = load32(block, at: i * 4) }
        var v = h + iv
        v[12] ^= UInt32(counter & 0xffff_ffff)
        v[13] ^= UInt32(counter >> 32)
        if isLast { v[14] = ~v[14] }

        func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
            v[a] = v[a] &+ v[b] &+ x
            v[d] = rotr(v[d] ^ v[a], 16)
            v[c] = v[c] &+ v[d]
            v[b] = rotr(v[b] ^ v[c], 12)
            v[a] = v[a] &+ v[b] &+ y
            v[d] = rotr(v[d] ^ v[a], 8)
            v[c] = v[c] &+ v[d]
            v[b] = rotr(v[b] ^ v[c], 7)
        }

        for round in 0..<10 {
            let s = sigma[round]
            g(0, 4, 8, 12, m[s[0]], m[s[1]])
            g(1, 5, 9, 13, m[s[2]], m[s[3]])
            g(2, 6, 10, 14, m[s[4]], m[s[5]])
            g(3, 7, 11, 15, m[s[6]], m[s[7]])
            g(0, 5, 10, 15, m[s[8]], m[s[9]])
            g(1, 6, 11, 12, m[s[10]], m[s[11]])
            g(2, 7, 8, 13, m[s[12]], m[s[13]])
            g(3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for i in 0..<8 { h[i] ^= v[i] ^ v[i + 8] }
    }

    /// Empty `key` means unkeyed hash. digestSize 1...32.
    public static func hash(_ data: Data, key: Data = Data(), digestSize: Int = 32) -> Data {
        precondition((1...32).contains(digestSize), "BLAKE2s digest size 1...32")
        precondition(key.count <= 32, "BLAKE2s key max 32 bytes")
        var h = iv
        h[0] ^= 0x0101_0000 ^ (UInt32(key.count) << 8) ^ UInt32(digestSize)

        var input = [UInt8]()
        if !key.isEmpty {
            input.append(contentsOf: key)
            input.append(contentsOf: [UInt8](repeating: 0, count: 64 - key.count))
        }
        input.append(contentsOf: data)

        if input.isEmpty {
            compress(h: &h, block: [UInt8](repeating: 0, count: 64),
                     counter: 0, isLast: true)
        } else {
            var offset = 0
            var counter: UInt64 = 0
            while input.count - offset > 64 {
                counter += 64
                compress(h: &h, block: Array(input[offset..<(offset + 64)]),
                         counter: counter, isLast: false)
                offset += 64
            }
            let remaining = Array(input[offset...])
            counter += UInt64(remaining.count)
            var block = remaining
            block.append(contentsOf: [UInt8](repeating: 0, count: 64 - remaining.count))
            compress(h: &h, block: block, counter: counter, isLast: true)
        }

        var out = Data()
        for word in h {
            out.append(UInt8(word & 0xff))
            out.append(UInt8((word >> 8) & 0xff))
            out.append(UInt8((word >> 16) & 0xff))
            out.append(UInt8((word >> 24) & 0xff))
        }
        return out.prefix(digestSize)
    }

    /// HMAC-BLAKE2s (used by the WireGuard KDF).
    public static func hmac(key: Data, data: Data) -> Data {
        var keyBytes = [UInt8](key)
        if keyBytes.count > 64 {
            keyBytes = [UInt8](hash(Data(keyBytes)))
        }
        keyBytes.append(contentsOf: [UInt8](repeating: 0, count: 64 - keyBytes.count))
        let ipad = Data(keyBytes.map { $0 ^ 0x36 })
        let opad = Data(keyBytes.map { $0 ^ 0x5c })
        return hash(opad + hash(ipad + data))
    }
}
