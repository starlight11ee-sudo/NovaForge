import Foundation

/// Arbitrary-precision unsigned integer, just enough for SRP.
///
/// Representation: `[UInt32]` little-endian limbs, normalized (no leading
/// zero limbs; zero is the empty array). Multiplication is schoolbook with a
/// `UInt64` accumulator; division is normalized word-at-a-time long division
/// (Knuth's Algorithm D shape: quotient digit estimated from the top two
/// limbs, then corrected downward against a trial product). That keeps a
/// 2048-bit modular exponentiation with a ~512-bit exponent practical even
/// in an unoptimized build, where bit-by-bit division would not be.
///
/// Hand-checkable vectors (also mirrored in a throwaway script during
/// development and checked against a reference bignum):
///   4^13 mod 497 = 445,  2^10 mod 1000 = 24,  7^0 mod 13 = 1,
///   5^3 mod 1 = 0,  (2^64 - 1) / (2^32 - 1) = 2^32 + 1 remainder 0.
struct BigUInt: Comparable, Equatable {
    /// Little-endian, normalized. Internal so SRP code in this module can
    /// inspect it if needed; treat as read-only outside this file.
    private(set) var limbs: [UInt32]

    private init(normalized limbs: [UInt32]) {
        self.limbs = BigUInt.normalized(limbs)
    }

    private static func normalized(_ limbs: [UInt32]) -> [UInt32] {
        var result: [UInt32] = limbs
        while let last: UInt32 = result.last, last == 0 {
            result.removeLast()
        }
        return result
    }

    // MARK: - Construction

    init() {
        self.limbs = []
    }

    init(_ value: UInt64) {
        if value == 0 {
            self.limbs = []
        } else if value <= 0xFFFF_FFFF {
            self.limbs = [UInt32(value)]
        } else {
            self.limbs = [UInt32(value & 0xFFFF_FFFF), UInt32(value >> 32)]
        }
    }

    /// Big-endian bytes; leading zero bytes are ignored, empty data is zero.
    init(data: Data) {
        let bytes: [UInt8] = [UInt8](data)
        var result: [UInt32] = []
        result.reserveCapacity((bytes.count + 3) / 4)
        var end: Int = bytes.count
        while end > 0 {
            let start: Int = max(0, end - 4)
            var limb: UInt32 = 0
            var i: Int = start
            while i < end {
                limb = (limb << 8) | UInt32(bytes[i])
                i += 1
            }
            result.append(limb)
            end = start
        }
        self.limbs = BigUInt.normalized(result)
    }

    /// Hex string, either case, optional `0x` prefix, odd length allowed.
    /// Traps on a non-hex character: this is for compile-time constants.
    init(hex: String) {
        var text: String = hex
        if text.hasPrefix("0x") || text.hasPrefix("0X") {
            text = String(text.dropFirst(2))
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity((text.count + 1) / 2)
        var pending: UInt8? = nil
        if text.count % 2 == 1 {
            pending = 0
        }
        for character in text {
            guard let digit: UInt8 = BigUInt.hexDigit(character) else {
                preconditionFailure("BigUInt(hex:) got a non-hex character")
            }
            if let high: UInt8 = pending {
                bytes.append((high << 4) | digit)
                pending = nil
            } else {
                pending = digit
            }
        }
        self.init(data: Data(bytes))
    }

    private static func hexDigit(_ character: Character) -> UInt8? {
        guard let value: UInt32 = character.unicodeScalars.first?.value,
              character.unicodeScalars.count == 1 else {
            return nil
        }
        switch value {
        case 48...57: return UInt8(value - 48)        // 0-9
        case 65...70: return UInt8(value - 65 + 10)   // A-F
        case 97...102: return UInt8(value - 97 + 10)  // a-f
        default: return nil
        }
    }

    // MARK: - Properties

    var isZero: Bool { limbs.isEmpty }

    var isOne: Bool { limbs.count == 1 && limbs[0] == 1 }

    var bitLength: Int {
        guard let top: UInt32 = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }

    func bit(_ i: Int) -> Bool {
        precondition(i >= 0, "BigUInt.bit: negative index")
        let limbIndex: Int = i / 32
        if limbIndex >= limbs.count { return false }
        return (limbs[limbIndex] >> UInt32(i % 32)) & 1 == 1
    }

    // MARK: - Serialization

    /// Minimal big-endian bytes; zero is a single zero byte (matching the
    /// original srp.py `minimal()` convention).
    func toData() -> Data {
        if isZero { return Data([0]) }
        var bytes: [UInt8] = []
        bytes.reserveCapacity((bitLength + 7) / 8)
        var i: Int = limbs.count - 1
        while i >= 0 {
            let limb: UInt32 = limbs[i]
            // Most significant limb contributes only its significant bytes.
            var shift: Int = 24
            if i == limbs.count - 1 {
                while shift > 0 && (limb >> UInt32(shift)) == 0 {
                    shift -= 8
                }
            }
            while shift >= 0 {
                bytes.append(UInt8((limb >> UInt32(shift)) & 0xFF))
                shift -= 8
            }
            i -= 1
        }
        return Data(bytes)
    }

    /// Big-endian bytes left-padded with zeros to exactly `length` bytes.
    /// Traps if the value does not fit (as Python's `to_bytes` would raise).
    func toData(paddedTo length: Int) -> Data {
        precondition(length >= 0, "BigUInt.toData(paddedTo:): negative length")
        if isZero {
            return Data(repeating: 0, count: length)
        }
        let minimal: Data = toData()
        precondition(minimal.count <= length,
                     "BigUInt.toData(paddedTo:): value wider than length")
        if minimal.count == length { return minimal }
        var out: Data = Data(repeating: 0, count: length - minimal.count)
        out.append(minimal)
        return out
    }

    // MARK: - Comparison

    static func == (lhs: BigUInt, rhs: BigUInt) -> Bool {
        lhs.limbs == rhs.limbs
    }

    static func < (lhs: BigUInt, rhs: BigUInt) -> Bool {
        compareLimbs(lhs.limbs, rhs.limbs) < 0
    }

    /// -1, 0 or 1. Both inputs must be normalized.
    private static func compareLimbs(_ a: [UInt32], _ b: [UInt32]) -> Int {
        if a.count != b.count {
            return a.count < b.count ? -1 : 1
        }
        var i: Int = a.count - 1
        while i >= 0 {
            if a[i] != b[i] {
                return a[i] < b[i] ? -1 : 1
            }
            i -= 1
        }
        return 0
    }

    // MARK: - Addition / subtraction

    static func + (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        let a: [UInt32] = lhs.limbs
        let b: [UInt32] = rhs.limbs
        let count: Int = max(a.count, b.count)
        var out: [UInt32] = [UInt32](repeating: 0, count: count)
        var carry: UInt64 = 0
        var i: Int = 0
        while i < count {
            var sum: UInt64 = carry
            if i < a.count { sum += UInt64(a[i]) }
            if i < b.count { sum += UInt64(b[i]) }
            out[i] = UInt32(sum & 0xFFFF_FFFF)
            carry = sum >> 32
            i += 1
        }
        if carry != 0 {
            out.append(UInt32(carry))
        }
        return BigUInt(normalized: out)
    }

    /// Requires `lhs >= rhs` (unsigned arithmetic; there is no wrap).
    static func - (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        precondition(lhs >= rhs, "BigUInt subtraction would go negative")
        return BigUInt(normalized: subtractLimbs(lhs.limbs, rhs.limbs))
    }

    /// `a - b` for normalized limbs, requiring `a >= b`.
    private static func subtractLimbs(_ a: [UInt32], _ b: [UInt32]) -> [UInt32] {
        var out: [UInt32] = [UInt32](repeating: 0, count: a.count)
        var borrow: Int64 = 0
        var i: Int = 0
        while i < a.count {
            var diff: Int64 = Int64(a[i]) - borrow
            if i < b.count {
                diff -= Int64(b[i])
            }
            if diff < 0 {
                diff += 4_294_967_296  // 2^32
                borrow = 1
            } else {
                borrow = 0
            }
            out[i] = UInt32(diff)
            i += 1
        }
        return normalized(out)
    }

    // MARK: - Multiplication

    static func * (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        let a: [UInt32] = lhs.limbs
        let b: [UInt32] = rhs.limbs
        if a.isEmpty || b.isEmpty { return BigUInt() }
        var out: [UInt32] = [UInt32](repeating: 0, count: a.count + b.count)
        var i: Int = 0
        while i < a.count {
            var carry: UInt64 = 0
            let ai: UInt64 = UInt64(a[i])
            var j: Int = 0
            while j < b.count {
                let total: UInt64 = UInt64(out[i + j]) + ai * UInt64(b[j]) + carry
                out[i + j] = UInt32(total & 0xFFFF_FFFF)
                carry = total >> 32
                j += 1
            }
            // out[i + b.count] is still zero here: earlier rows wrote at
            // most up to index (i - 1) + b.count, so the carry fits.
            out[i + b.count] = UInt32(carry)
            i += 1
        }
        return BigUInt(normalized: out)
    }

    /// Multiply normalized limbs by a single limb.
    private static func multiplyLimbs(_ a: [UInt32], by digit: UInt32) -> [UInt32] {
        if digit == 0 || a.isEmpty { return [] }
        var out: [UInt32] = [UInt32](repeating: 0, count: a.count)
        var carry: UInt64 = 0
        let d: UInt64 = UInt64(digit)
        var i: Int = 0
        while i < a.count {
            let total: UInt64 = UInt64(a[i]) * d + carry
            out[i] = UInt32(total & 0xFFFF_FFFF)
            carry = total >> 32
            i += 1
        }
        if carry != 0 {
            out.append(UInt32(carry))
        }
        return normalized(out)
    }

    // MARK: - Shifts

    func shiftedLeft(bits: Int) -> BigUInt {
        precondition(bits >= 0, "BigUInt.shiftedLeft: negative count")
        if isZero || bits == 0 { return self }
        let limbShift: Int = bits / 32
        let bitShift: Int = bits % 32
        var out: [UInt32] = [UInt32](repeating: 0, count: limbShift)
        if bitShift == 0 {
            out.append(contentsOf: limbs)
        } else {
            var carry: UInt32 = 0
            for limb in limbs {
                out.append((limb << UInt32(bitShift)) | carry)
                carry = limb >> UInt32(32 - bitShift)
            }
            if carry != 0 {
                out.append(carry)
            }
        }
        return BigUInt(normalized: out)
    }

    func shiftedRight(bits: Int) -> BigUInt {
        precondition(bits >= 0, "BigUInt.shiftedRight: negative count")
        let limbShift: Int = bits / 32
        let bitShift: Int = bits % 32
        if limbShift >= limbs.count { return BigUInt() }
        let rest: [UInt32] = Array(limbs[limbShift...])
        if bitShift == 0 {
            return BigUInt(normalized: rest)
        }
        var out: [UInt32] = [UInt32](repeating: 0, count: rest.count)
        var i: Int = 0
        while i < rest.count {
            var value: UInt32 = rest[i] >> UInt32(bitShift)
            if i + 1 < rest.count {
                value |= rest[i + 1] << UInt32(32 - bitShift)
            }
            out[i] = value
            i += 1
        }
        return BigUInt(normalized: out)
    }

    // MARK: - Division

    static func % (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        precondition(!rhs.isZero, "BigUInt modulo by zero")
        return divmod(lhs, rhs).remainder
    }

    /// Quotient and remainder by normalized long division. The divisor is
    /// shifted so its top limb has the high bit set, which makes the
    /// two-limb quotient-digit estimate at most a couple too large; the
    /// estimate is then corrected downward against an exact trial product,
    /// so correctness does not depend on the estimate being tight.
    private static func divmod(_ a: BigUInt, _ b: BigUInt)
        -> (quotient: BigUInt, remainder: BigUInt) {
        if a < b {
            return (BigUInt(), a)
        }
        if b.limbs.count == 1 {
            let divisor: UInt64 = UInt64(b.limbs[0])
            var quotient: [UInt32] = [UInt32](repeating: 0, count: a.limbs.count)
            var remainder: UInt64 = 0
            var i: Int = a.limbs.count - 1
            while i >= 0 {
                let current: UInt64 = (remainder << 32) | UInt64(a.limbs[i])
                quotient[i] = UInt32(current / divisor)
                remainder = current % divisor
                i -= 1
            }
            let remainderLimbs: [UInt32] = remainder == 0 ? [] : [UInt32(remainder)]
            return (BigUInt(normalized: quotient),
                    BigUInt(normalized: remainderLimbs))
        }

        let shift: Int = b.limbs[b.limbs.count - 1].leadingZeroBitCount
        let v: [UInt32] = b.shiftedLeft(bits: shift).limbs
        var u: [UInt32] = a.shiftedLeft(bits: shift).limbs
        let n: Int = v.count
        let m: Int = u.count - n
        // The loop reads u[j + n] for j == m, so u needs m + n + 1 limbs.
        while u.count < m + n + 1 {
            u.append(0)
        }
        var quotient: [UInt32] = [UInt32](repeating: 0, count: m + 1)
        let vTop: UInt64 = UInt64(v[n - 1])
        let vNext: UInt64 = UInt64(v[n - 2])

        var j: Int = m
        while j >= 0 {
            let numerator: UInt64 = (UInt64(u[j + n]) << 32) | UInt64(u[j + n - 1])
            var qhat: UInt64 = numerator / vTop
            var rhat: UInt64 = numerator % vTop
            // Refine the estimate (Knuth D3). Short-circuiting keeps
            // qhat * vNext inside UInt64: it only runs when qhat < 2^32.
            while true {
                if qhat <= 0xFFFF_FFFF
                    && qhat * vNext <= (rhat << 32) | UInt64(u[j + n - 2]) {
                    break
                }
                qhat -= 1
                rhat += vTop
                if rhat > 0xFFFF_FFFF {
                    break
                }
            }
            // Exact correction: while the trial product exceeds the current
            // segment of u, step the digit down. qhat is now < 2^32.
            if qhat > 0xFFFF_FFFF {
                qhat = 0xFFFF_FFFF
            }
            var trial: [UInt32] = multiplyLimbs(v, by: UInt32(qhat))
            let segment: [UInt32] = normalized(Array(u[j..<(j + n + 1)]))
            while compareLimbs(trial, segment) > 0 {
                // qhat == 0 means trial == 0, which cannot exceed
                // segment; guard anyway so a math slip degrades to
                // a wrong digit, never a trap (crash) mid-pairing.
                if qhat == 0 { break }
                qhat -= 1
                if compareLimbs(trial, v) < 0 {
                    trial = []
                    break
                }
                trial = subtractLimbs(trial, v)
            }
            let diff: [UInt32] = subtractLimbs(segment, trial)
            var i: Int = 0
            while i < n + 1 {
                u[j + i] = i < diff.count ? diff[i] : 0
                i += 1
            }
            quotient[j] = UInt32(qhat)
            j -= 1
        }
        let remainder: BigUInt = BigUInt(normalized: Array(u[0..<n]))
            .shiftedRight(bits: shift)
        return (BigUInt(normalized: quotient), remainder)
    }

    // MARK: - Modular exponentiation

    /// `self^exponent mod modulus`, square-and-multiply from the low bit.
    func modPow(exponent: BigUInt, modulus: BigUInt) -> BigUInt {
        precondition(!modulus.isZero, "BigUInt.modPow: zero modulus")
        if modulus.isOne { return BigUInt() }
        var result: BigUInt = BigUInt(1)
        var base: BigUInt = self % modulus
        let bits: Int = exponent.bitLength
        var i: Int = 0
        while i < bits {
            if exponent.bit(i) {
                result = (result * base) % modulus
            }
            if i + 1 < bits {
                base = (base * base) % modulus
            }
            i += 1
        }
        return result
    }
}
