import Foundation

/// SipHash-2-4. Port of pairing/siphash.py
enum SipHash {
    static func hash24(key: [UInt8], data: [UInt8]) -> UInt64 {
        precondition(key.count >= 16, "SipHash key must be 16 bytes")
        func le64(_ b: ArraySlice<UInt8>) -> UInt64 {
            var v: UInt64 = 0
            for (i, byte) in b.enumerated() { v |= UInt64(byte) << (8 * UInt64(i)) }
            return v
        }
        func rotl(_ x: UInt64, _ b: UInt64) -> UInt64 { (x << b) | (x >> (64 - b)) }

        let k0 = le64(key[0..<8]), k1 = le64(key[8..<16])
        var v0 = k0 ^ 0x736F6D6570736575
        var v1 = k1 ^ 0x646F72616E646F6D
        var v2 = k0 ^ 0x6C7967656E657261
        var v3 = k1 ^ 0x7465646279746573

        func sipRound() {
            v0 = v0 &+ v1; v1 = rotl(v1, 13) ^ v0; v0 = rotl(v0, 32)
            v2 = v2 &+ v3; v3 = rotl(v3, 16) ^ v2
            v0 = v0 &+ v3; v3 = rotl(v3, 21) ^ v0
            v2 = v2 &+ v1; v1 = rotl(v1, 17) ^ v2; v2 = rotl(v2, 32)
        }

        let n = data.count - data.count % 8
        var i = 0
        while i < n {
            let m = le64(data[i ..< i + 8])
            v3 ^= m; sipRound(); sipRound(); v0 ^= m
            i += 8
        }
        var last = UInt64(data.count & 0xFF) << 56
        for (j, byte) in data[n...].enumerated() { last |= UInt64(byte) << (8 * UInt64(j)) }
        v3 ^= last; sipRound(); sipRound(); v0 ^= last
        v2 ^= 0xFF
        for _ in 0..<4 { sipRound() }
        return v0 ^ v1 ^ v2 ^ v3
    }
}
