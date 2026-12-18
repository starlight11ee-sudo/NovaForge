import Foundation

/// OPACK, Apple's compact binary encoding (pair-setup M5/M6 dictionaries).
/// Decoding keeps a back-reference table: every out-of-line scalar
/// (sized integer, real, string, data) is interned the first time it appears, and
/// tags 0xA0..0xC4 point back into it. Inline integers and
/// collections are never interned.
/// Port of: pairing/opack.py
/// Note: the Python version cannot encode negative ints, so only
/// UInt64 is supported here. Null (0x04) decoding is supported here; it was not in Python.
public indirect enum OPACKValue: Equatable {
    case null
    case bool(Bool)
    case uint(UInt64)
    case double(Double)
    case string(String)
    case data(Data)
    case array([OPACKValue])
    case dict([Pair])

    public struct Pair: Equatable {
        public let key: String
        public let value: OPACKValue
        public init(key: String, value: OPACKValue) {
            self.key = key
            self.value = value
        }
    }
}

public enum OPACK {
    public enum OPACKError: Error, CustomStringConvertible {
        case truncated
        case badLengthTag(UInt8)
        case backReferenceOutOfRange(Int, Int)
        case unterminatedCollection
        case unsupportedTag(UInt8)
        case trailingBytes
        case invalidUTF8
        public var description: String {
            switch self {
            case .truncated: return "truncated OPACK"
            case .badLengthTag(let tag): return String(format: "bad OPACK length tag 0x%02x", tag)
            case .backReferenceOutOfRange(let index, let seen):
                return "OPACK back-reference \(index) out of range (\(seen) seen)"
            case .unterminatedCollection: return "unterminated OPACK collection"
            case .unsupportedTag(let tag): return String(format: "unsupported OPACK tag 0x%02x", tag)
            case .trailingBytes: return "trailing bytes after OPACK value"
            case .invalidUTF8: return "invalid UTF-8 in OPACK string"
            }
        }
    }

    // MARK: - Encoding

    private static func appendLength(_ out: inout Data, _ n: Int, inline: UInt8,
                                     ladder: [UInt8]) {
        if n <= 0x20 {
            out.append(inline + UInt8(n))
        } else if n <= 0xff {
            out.append(ladder[0]); out.append(UInt8(n))
        } else if n <= 0xffff {
            out.append(ladder[1]); appendLE(&out, UInt64(n), bytes: 2)
        } else if n <= 0xffff_ffff {
            out.append(ladder[2]); appendLE(&out, UInt64(n), bytes: 4)
        } else {
            out.append(ladder[3]); appendLE(&out, UInt64(n), bytes: 8)
        }
    }

    private static func appendLE(_ out: inout Data, _ value: UInt64, bytes: Int) {
        for i in 0..<bytes {
            out.append(UInt8((value >> UInt64(8 * i)) & 0xff))
        }
    }

    private static func encodeValue(_ value: OPACKValue, into out: inout Data) {
        switch value {
        case .null:
            out.append(0x04)
        case .bool(let b):
            out.append(b ? 0x01 : 0x02)
        case .uint(let v):
            if v <= 0x27 {
                out.append(UInt8(v) + 8)
            } else if v <= 0xff {
                out.append(0x30); out.append(UInt8(v))
            } else if v <= 0xffff {
                out.append(0x31); appendLE(&out, v, bytes: 2)
            } else if v <= 0xffff_ffff {
                out.append(0x32); appendLE(&out, v, bytes: 4)
            } else {
                out.append(0x33); appendLE(&out, v, bytes: 8)
            }
        case .double(let d):
            out.append(0x36)
            appendLE(&out, d.bitPattern, bytes: 8)
        case .string(let s):
            let raw = Data(s.utf8)
            appendLength(&out, raw.count, inline: 0x40, ladder: [0x61, 0x62, 0x63, 0x64])
            out.append(raw)
        case .data(let d):
            appendLength(&out, d.count, inline: 0x70, ladder: [0x91, 0x92, 0x93, 0x94])
            out.append(d)
        case .array(let items):
            out.append(items.count < 15 ? 0xd0 + UInt8(items.count) : 0xdf)
            for item in items { encodeValue(item, into: &out) }
            if items.count >= 15 { out.append(0x03) }
        case .dict(let pairs):
            out.append(pairs.count < 15 ? 0xe0 + UInt8(pairs.count) : 0xef)
            for pair in pairs {
                encodeValue(.string(pair.key), into: &out)
                encodeValue(pair.value, into: &out)
            }
            if pairs.count >= 15 { out.append(0x03) }
        }
    }

    public static func encode(_ value: OPACKValue) -> Data {
        var out = Data()
        encodeValue(value, into: &out)
        return out
    }

    // MARK: - Decoding

    private final class Reader {
        let bytes: [UInt8]
        var pos = 0
        var objects: [OPACKValue] = []
        var depth = 0

        init(_ data: Data) { bytes = [UInt8](data) }

        func take(_ n: Int) throws -> [UInt8] {
            guard n >= 0, n <= bytes.count - pos else {
                throw OPACKError.truncated
            }
            let end = pos + n
            defer { pos = end }
            return Array(bytes[pos..<end])
        }

        func uint(_ size: Int) throws -> UInt64 {
            let chunk = try take(size)
            var value: UInt64 = 0
            for (i, byte) in chunk.enumerated() {
                value |= UInt64(byte) << UInt64(8 * i)
            }
            return value
        }

        func remember(_ value: OPACKValue) -> OPACKValue {
            if !objects.contains(value) { objects.append(value) }
            return value
        }

        func sizedLength(tag: UInt8, inline: UInt8) throws -> Int {
            let u8Tag = inline + 0x21
            if tag < u8Tag { return Int(tag - inline) }
            let sizes = [1, 2, 4, 8]
            let index = Int(tag - u8Tag)
            guard sizes.indices.contains(index) else { throw OPACKError.badLengthTag(tag) }
            let raw = try uint(sizes[index])
            guard raw <= UInt64(bytes.count) else {
                throw OPACKError.truncated
            }
            return Int(raw)
        }

        func lookup(_ index: Int) throws -> OPACKValue {
            guard index < objects.count else {
                throw OPACKError.backReferenceOutOfRange(index, objects.count)
            }
            return objects[index]
        }

        func peek() throws -> UInt8 {
            guard pos < bytes.count else { throw OPACKError.unterminatedCollection }
            return bytes[pos]
        }

        func value() throws -> OPACKValue {
            depth += 1
            defer { depth -= 1 }
            guard depth <= 64 else { throw OPACKError.truncated }
            let tag = try take(1)[0]
            switch tag {
            case 0x01: return .bool(true)
            case 0x02: return .bool(false)
            case 0x04: return .null
            case 0x08...0x2f:
                return .uint(UInt64(tag - 8))
            case 0x30...0x33:
                return remember(.uint(try uint(1 << Int(tag - 0x30))))
            case 0x35:
                let bits = UInt32(try uint(4))
                return remember(.double(Double(Float(bitPattern: bits))))
            case 0x36:
                return remember(.double(Double(bitPattern: try uint(8))))
            case 0x40...0x64:
                let n = try sizedLength(tag: tag, inline: 0x40)
                let raw = try take(n)
                guard let s = String(bytes: raw, encoding: .utf8) else {
                    throw OPACKError.invalidUTF8
                }
                return remember(.string(s))
            case 0x70...0x94:
                let n = try sizedLength(tag: tag, inline: 0x70)
                return remember(.data(Data(try take(n))))
            case 0xa0...0xc0:
                return try lookup(Int(tag - 0xa0))
            case 0xc1...0xc4:
                let rawIndex = try uint(1 << Int(tag - 0xc1))
                guard rawIndex <= UInt64(objects.count) else {
                    throw OPACKError.backReferenceOutOfRange(
                        Int(clamping: rawIndex), objects.count)
                }
                return try lookup(Int(rawIndex))
            case 0xd0...0xdf:
                var items: [OPACKValue] = []
                if tag == 0xdf {
                    while try peek() != 0x03 { items.append(try value()) }
                    pos += 1
                } else {
                    for _ in 0..<Int(tag - 0xd0) { items.append(try value()) }
                }
                return .array(items)
            case 0xe0...0xef:
                var pairs: [OPACKValue.Pair] = []
                func entry() throws {
                    let key = try value()
                    let keyText: String
                    if case .string(let s) = key { keyText = s } else { keyText = "\(key)" }
                    pairs.append(OPACKValue.Pair(key: keyText, value: try value()))
                }
                if tag == 0xef {
                    while try peek() != 0x03 { try entry() }
                    pos += 1
                } else {
                    for _ in 0..<Int(tag - 0xe0) { try entry() }
                }
                return .dict(pairs)
            default:
                throw OPACKError.unsupportedTag(tag)
            }
        }
    }

    public static func decode(_ data: Data) throws -> OPACKValue {
        let reader = Reader(data)
        let value = try reader.value()
        guard reader.pos == reader.bytes.count else { throw OPACKError.trailingBytes }
        return value
    }
}
