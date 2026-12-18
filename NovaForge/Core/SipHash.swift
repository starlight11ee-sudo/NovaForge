import Foundation

/// SipHash-2-4 (Aumasson & Bernstein, public domain algorithm).
/// Port of: pairing/siphash.py
public enum SipHash {
    private static func rotl(_ x: UInt64, _ b: UInt64) -> UInt64 {
        (x << b) | (x >> (64 - b))
    }

    private static func round(_ v0: inout UInt64, _ v1: inout UInt64,
                              _ v2: inout UInt64, _ v3: inout UInt64) {
        v0 = v0 &+ v1
        v1 = rotl(v1, 13) ^ v0
        v0 = rotl(v0, 32)
        v2 = v2 &+ v3
        v3 = rotl(v3, 16) ^ v2
        v0 = v0 &+ v3
        v3 = rotl(v3, 21) ^ v0
        v2 = v2 &+ v1
        v1 = rotl(v1, 17) ^ v2
        v2 = rotl(v2, 32)
    }

    private static func loadLE(_ bytes: [UInt8], at offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for i in 0..<8 {
            value |= UInt64(bytes[offset + i]) << UInt64(8 * i)
        }
        return value
    }

    /// `key` must be at least 16 bytes; only the first 16 bytes are used
    /// (as in the Python version).
    public static func hash24(key: Data, data: Data) -> UInt64 {
        precondition(key.count >= 16, "SipHash key must be at least 16 bytes")
        let keyBytes = [UInt8](key)
        let bytes = [UInt8](data)
        let k0 = loadLE(keyBytes, at: 0)
        let k1 = loadLE(keyBytes, at: 8)
        var v0 = k0 ^ 0x736f_6d65_7073_6575
        var v1 = k1 ^ 0x646f_7261_6e64_6f6d
        var v2 = k0 ^ 0x6c79_6765_6e65_7261
        var v3 = k1 ^ 0x7465_6462_7974_6573

        let n = bytes.count - bytes.count % 8
        var i = 0
        while i < n {
            let m = loadLE(bytes, at: i)
            v3 ^= m
            round(&v0, &v1, &v2, &v3)
            round(&v0, &v1, &v2, &v3)
            v0 ^= m
            i += 8
        }
        var last = UInt64(bytes.count & 0xff) << 56
        for (index, byte) in bytes[n...].enumerated() where n < bytes.count {
            last |= UInt64(byte) << UInt64(8 * index)
        }
        v3 ^= last
        round(&v0, &v1, &v2, &v3)
        round(&v0, &v1, &v2, &v3)
        v0 ^= last
        v2 ^= 0xff
        for _ in 0..<4 {
            round(&v0, &v1, &v2, &v3)
        }
        return v0 ^ v1 ^ v2 ^ v3
    }
}
