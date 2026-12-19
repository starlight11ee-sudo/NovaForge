import Foundation

/// Montgomery arithmetic for one odd modulus (SRP groups). Numbers are little-endian UInt32 limbs.
/// Port of the algorithm checked against Python's pow() for 2048 and 3072 bits.
struct Modulus {
    let n: [UInt32]
    let L: Int
    private let n0inv: UInt32
    private let r2: [UInt32]
    private let oneMont: [UInt32]
    private let one: [UInt32]

    init(bigEndian bytes: [UInt8]) {
        var limbs = Modulus.limbs(bigEndian: bytes)
        while limbs.count > 1 && limbs.last == 0 { limbs.removeLast() }
        let l = limbs.count
        let n0 = limbs[0]
        var inv = n0
        for _ in 0..<5 { inv = inv &* (2 &- n0 &* inv) }
        let ninv = 0 &- inv
        var x = [UInt32](repeating: 0, count: l); x[0] = 1
        for _ in 0..<(64 * l) { x = Modulus.dbl(x, limbs) }
        var o = [UInt32](repeating: 0, count: l); o[0] = 1
        n = limbs; L = l; n0inv = ninv; r2 = x; one = o
        oneMont = Modulus.mont(o, x, limbs, ninv)
    }

    // MARK: conversions

    static func limbs(bigEndian b: [UInt8]) -> [UInt32] {
        var out = [UInt32](repeating: 0, count: max(1, (b.count + 3) / 4))
        for (i, byte) in b.reversed().enumerated() { out[i / 4] |= UInt32(byte) << UInt32(8 * (i % 4)) }
        return out
    }

    /// Big-endian bytes, `count` long (left-padded) or minimal when nil (at least one byte).
    static func bytes(_ v: [UInt32], count: Int? = nil) -> [UInt8] {
        var out = [UInt8]()
        for limb in v.reversed() { for s in [24, 16, 8, 0] { out.append(UInt8((limb >> UInt32(s)) & 0xFF)) } }
        if let c = count {
            if out.count > c { out = Array(out.suffix(c)) }
            else if out.count < c { out = [UInt8](repeating: 0, count: c - out.count) + out }
            return out
        }
        while out.count > 1 && out.first == 0 { out.removeFirst() }
        return out
    }

    // MARK: limb helpers

    static func ge(_ a: [UInt32], _ b: [UInt32]) -> Bool {
        var i = a.count - 1
        while i >= 0 { if a[i] != b[i] { return a[i] > b[i] }; i -= 1 }
        return true
    }

    static func sub(_ a: [UInt32], _ b: [UInt32]) -> [UInt32] {
        var out = a; var borrow: Int64 = 0
        for i in 0..<a.count {
            var d = Int64(a[i]) - Int64(b[i]) - borrow
            if d < 0 { d += 1 << 32; borrow = 1 } else { borrow = 0 }
            out[i] = UInt32(truncatingIfNeeded: d)
        }
        return out
    }

    static func dbl(_ x: [UInt32], _ n: [UInt32]) -> [UInt32] {
        var out = x; var carry: UInt32 = 0
        for i in 0..<out.count {
            let nc = out[i] >> 31
            out[i] = (out[i] << 1) | carry
            carry = nc
        }
        if carry != 0 || ge(out, n) { out = sub(out, n) }
        return out
    }

    /// Montgomery product a*b*R^-1 mod n (CIOS). Inputs have L limbs and are < n.
    static func mont(_ a: [UInt32], _ b: [UInt32], _ n: [UInt32], _ n0inv: UInt32) -> [UInt32] {
        let L = n.count
        var t = [UInt32](repeating: 0, count: L + 2)
        for i in 0..<L {
            var carry: UInt64 = 0
            let ai = UInt64(a[i])
            for j in 0..<L {
                let v = UInt64(t[j]) + ai * UInt64(b[j]) + carry
                t[j] = UInt32(truncatingIfNeeded: v); carry = v >> 32
            }
            var v = UInt64(t[L]) + carry
            t[L] = UInt32(truncatingIfNeeded: v); t[L + 1] = UInt32(truncatingIfNeeded: v >> 32)
            let m = UInt64(t[0] &* n0inv)
            v = UInt64(t[0]) + m * UInt64(n[0]); carry = v >> 32
            if L > 1 {
                for j in 1..<L {
                    v = UInt64(t[j]) + m * UInt64(n[j]) + carry
                    t[j - 1] = UInt32(truncatingIfNeeded: v); carry = v >> 32
                }
            }
            v = UInt64(t[L]) + carry
            t[L - 1] = UInt32(truncatingIfNeeded: v); carry = v >> 32
            t[L] = t[L + 1] &+ UInt32(truncatingIfNeeded: carry)
        }
        var res = Array(t[0..<L])
        if t[L] != 0 || ge(res, n) { res = sub(res, n) }
        return res
    }

    // MARK: modular operations (values are reduced once if they are < 2n)

    func fit(_ v: [UInt32]) -> [UInt32] {
        var out = v
        if out.count < L { out += [UInt32](repeating: 0, count: L - out.count) }
        if out.count > L { out = Array(out[0..<L]) }
        if Modulus.ge(out, n) { out = Modulus.sub(out, n) }
        return out
    }

    func mulMod(_ a: [UInt32], _ b: [UInt32]) -> [UInt32] {
        let p = Modulus.mont(fit(a), fit(b), n, n0inv)
        return Modulus.mont(p, r2, n, n0inv)
    }

    func addMod(_ a: [UInt32], _ b: [UInt32]) -> [UInt32] {
        let x = fit(a), y = fit(b)
        var out = [UInt32](repeating: 0, count: L); var c: UInt64 = 0
        for i in 0..<L {
            let v = UInt64(x[i]) + UInt64(y[i]) + c
            out[i] = UInt32(truncatingIfNeeded: v); c = v >> 32
        }
        if c != 0 || Modulus.ge(out, n) { out = Modulus.sub(out, n) }
        return out
    }

    func isZero(_ a: [UInt32]) -> Bool { fit(a).allSatisfy { $0 == 0 } }

    func powMod(_ base: [UInt32], _ exp: [UInt32]) -> [UInt32] {
        let b = Modulus.mont(fit(base), r2, n, n0inv)
        var r = oneMont
        var started = false
        var li = exp.count - 1
        while li >= 0 {
            var bit = 31
            while bit >= 0 {
                if started { r = Modulus.mont(r, r, n, n0inv) }
                if (exp[li] >> UInt32(bit)) & 1 == 1 {
                    r = started ? Modulus.mont(r, b, n, n0inv) : b
                    started = true
                }
                bit -= 1
            }
            li -= 1
        }
        if !started { return one }
        return Modulus.mont(r, one, n, n0inv)
    }
}

// MARK: plain (non-modular) helpers for SRP exponents

extension Modulus {
    static func mulPlain(_ a: [UInt32], _ b: [UInt32]) -> [UInt32] {
        var out = [UInt32](repeating: 0, count: a.count + b.count)
        for i in 0..<a.count {
            var carry: UInt64 = 0
            for j in 0..<b.count {
                let v = UInt64(out[i + j]) + UInt64(a[i]) * UInt64(b[j]) + carry
                out[i + j] = UInt32(truncatingIfNeeded: v); carry = v >> 32
            }
            out[i + b.count] = UInt32(truncatingIfNeeded: carry)
        }
        return out
    }

    static func addPlain(_ a: [UInt32], _ b: [UInt32]) -> [UInt32] {
        let n = max(a.count, b.count)
        var out = [UInt32](); var carry: UInt64 = 0
        for i in 0..<n {
            let v = UInt64(i < a.count ? a[i] : 0) + UInt64(i < b.count ? b[i] : 0) + carry
            out.append(UInt32(truncatingIfNeeded: v)); carry = v >> 32
        }
        out.append(UInt32(truncatingIfNeeded: carry))
        return out
    }

    /// n - a (mod n)
    func negate(_ a: [UInt32]) -> [UInt32] {
        let x = fit(a)
        return x.allSatisfy { $0 == 0 } ? x : Modulus.sub(n, x)
    }
}
