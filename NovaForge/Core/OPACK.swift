import Foundation

/// OPACK, Apple's compact encoding, for pair-setup M5/M6. Port of pairing/opack.py.
indirect enum OPACK {
    case bool(Bool), int(Int), real(Double), str(String), data(Data)
    case array([OPACK]), dict([(String, OPACK)])

    var string: String? { if case .str(let s) = self { return s }; return nil }
    var bytes: Data? { if case .data(let d) = self { return d }; return nil }
    subscript(key: String) -> OPACK? {
        if case .dict(let items) = self { return items.first { $0.0 == key }?.1 }
        return nil
    }
}

enum OPACKError: Error { case truncated, badTag(UInt8), backRef(Int), trailing, unterminated }

enum OPACKCoder {
    // MARK: encode

    private static func putLen(_ out: inout [UInt8], _ n: Int, inline: UInt8, ladder: [UInt8]) {
        func le(_ v: Int, _ size: Int) -> [UInt8] { (0..<size).map { UInt8((v >> (8 * $0)) & 0xFF) } }
        if n <= 0x20 { out.append(inline + UInt8(n)) }
        else if n <= 0xFF { out += [ladder[0], UInt8(n)] }
        else if n <= 0xFFFF { out.append(ladder[1]); out += le(n, 2) }
        else if n <= 0xFFFF_FFFF { out.append(ladder[2]); out += le(n, 4) }
        else { out.append(ladder[3]); out += le(n, 8) }
    }

    private static func enc(_ v: OPACK, _ out: inout [UInt8]) {
        func le(_ x: Int, _ size: Int) -> [UInt8] { (0..<size).map { UInt8((x >> (8 * $0)) & 0xFF) } }
        switch v {
        case .bool(let b): out.append(b ? 0x01 : 0x02)
        case .int(let i):
            if i <= 0x27 { out.append(UInt8(i + 8)) }
            else if i <= 0xFF { out += [0x30, UInt8(i)] }
            else if i <= 0xFFFF { out.append(0x31); out += le(i, 2) }
            else if i <= 0xFFFF_FFFF { out.append(0x32); out += le(i, 4) }
            else { out.append(0x33); out += le(i, 8) }
        case .real(let d):
            out.append(0x36)
            var bits = d.bitPattern.littleEndian
            withUnsafeBytes(of: &bits) { out += $0 }
        case .str(let s):
            let raw = [UInt8](s.utf8)
            putLen(&out, raw.count, inline: 0x40, ladder: [0x61, 0x62, 0x63, 0x64]); out += raw
        case .data(let d):
            putLen(&out, d.count, inline: 0x70, ladder: [0x91, 0x92, 0x93, 0x94]); out += d
        case .array(let items):
            out.append(items.count < 15 ? UInt8(0xD0 + items.count) : 0xDF)
            for i in items { enc(i, &out) }
            if items.count >= 15 { out.append(0x03) }
        case .dict(let items):
            out.append(items.count < 15 ? UInt8(0xE0 + items.count) : 0xEF)
            for (k, i) in items { enc(.str(k), &out); enc(i, &out) }
            if items.count >= 15 { out.append(0x03) }
        }
    }

    static func encode(_ v: OPACK) -> Data { var out = [UInt8](); enc(v, &out); return Data(out) }

    // MARK: decode

    private final class Reader {
        let data: [UInt8]; var pos = 0; var objects: [OPACK] = []
        init(_ d: [UInt8]) { data = d }

        func take(_ n: Int) throws -> [UInt8] {
            guard pos + n <= data.count else { throw OPACKError.truncated }
            defer { pos += n }
            return Array(data[pos..<pos + n])
        }
        func uint(_ size: Int) throws -> Int {
            try take(size).enumerated().reduce(0) { $0 | (Int($1.element) << (8 * $1.offset)) }
        }
        func same(_ a: OPACK, _ b: OPACK) -> Bool {
            switch (a, b) {
            case (.int(let x), .int(let y)): return x == y
            case (.real(let x), .real(let y)): return x == y
            case (.str(let x), .str(let y)): return x == y
            case (.data(let x), .data(let y)): return x == y
            default: return false
            }
        }
        @discardableResult func remember(_ v: OPACK) -> OPACK {
            if !objects.contains(where: { same($0, v) }) { objects.append(v) }
            return v
        }
        func sizedLen(_ tag: UInt8, _ inline: UInt8) throws -> Int {
            let u8 = inline + 0x21
            if tag < u8 { return Int(tag - inline) }
            guard let size = [0: 1, 1: 2, 2: 4, 3: 8][Int(tag - u8)] else { throw OPACKError.badTag(tag) }
            return try uint(size)
        }
        func lookup(_ i: Int) throws -> OPACK {
            guard i < objects.count else { throw OPACKError.backRef(i) }
            return objects[i]
        }
        func peek() throws -> UInt8 {
            guard pos < data.count else { throw OPACKError.unterminated }
            return data[pos]
        }

        func value() throws -> OPACK {
            let tag = try take(1)[0]
            switch tag {
            case 0x01: return .bool(true)
            case 0x02: return .bool(false)
            case 0x08...0x2F: return .int(Int(tag) - 8)
            case 0x30...0x33:
                let n = try uint(1 << Int(tag - 0x30))
                return remember(.int(n))
            case 0x35:
                let b = try take(4); let bits = b.enumerated().reduce(UInt32(0)) { $0 | (UInt32($1.element) << UInt32(8 * $1.offset)) }
                return remember(.real(Double(Float(bitPattern: bits))))
            case 0x36:
                let b = try take(8); let bits = b.enumerated().reduce(UInt64(0)) { $0 | (UInt64($1.element) << UInt64(8 * $1.offset)) }
                return remember(.real(Double(bitPattern: bits)))
            case 0x40...0x64:
                let n = try sizedLen(tag, 0x40)
                let raw = try take(n)
                return remember(.str(String(decoding: raw, as: UTF8.self)))
            case 0x70...0x94:
                let n = try sizedLen(tag, 0x70)
                let raw = try take(n)
                return remember(.data(Data(raw)))
            case 0xA0...0xC0: return try lookup(Int(tag) - 0xA0)
            case 0xC1...0xC4:
                let idx = try uint(1 << Int(tag - 0xC1))
                return try lookup(idx)
            case 0xD0...0xDF:
                var items: [OPACK] = []
                if tag == 0xDF {
                    while try peek() != 0x03 { items.append(try value()) }
                    pos += 1
                } else { for _ in 0..<Int(tag - 0xD0) { items.append(try value()) } }
                return .array(items)
            case 0xE0...0xEF:
                var items: [(String, OPACK)] = []
                func entry() throws {
                    let k = try value(); let v = try value()
                    if case .str(let s) = k { items.append((s, v)) } else { items.append(("\(k)", v)) }
                }
                if tag == 0xEF {
                    while try peek() != 0x03 { try entry() }
                    pos += 1
                } else { for _ in 0..<Int(tag - 0xE0) { try entry() } }
                return .dict(items)
            default: throw OPACKError.badTag(tag)
            }
        }
    }

    static func decode(_ d: Data) throws -> OPACK {
        let r = Reader([UInt8](d))
        let v = try r.value()
        if r.pos != r.data.count { throw OPACKError.trailing }
        return v
    }
}
