import Foundation

/// Just enough DERKit for CSRs, certificates, PKCS#12 and CMS:
/// an encoder and a TLV reader.
/// Port of: der.py
public enum DERKit {
    public enum DERError: Error, CustomStringConvertible {
        case truncated
        case badLength
        case notCertificate
        case shortCertificate
        public var description: String {
            switch self {
            case .truncated: return "truncated DERKit"
            case .badLength: return "bad DERKit length"
            case .notCertificate: return "not a certificate"
            case .shortCertificate: return "short certificate"
            }
        }
    }

    // MARK: - Encoding

    public static func length(_ n: Int) -> Data {
        if n < 0x80 { return Data([UInt8(n)]) }
        var raw: [UInt8] = []
        var value = n
        while value > 0 {
            raw.insert(UInt8(value & 0xff), at: 0)
            value >>= 8
        }
        return Data([UInt8(0x80 | raw.count)] + raw)
    }

    public static func tlv(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        out.append(length(content.count))
        out.append(content)
        return out
    }

    public static func sequence(_ parts: [Data]) -> Data {
        tlv(tag: 0x30, content: parts.reduce(Data(), +))
    }

    public static func setOf(_ parts: [Data]) -> Data {
        tlv(tag: 0x31, content: parts.reduce(Data(), +))
    }

    /// Turns big-endian unsigned bytes into a DERKit INTEGER (with sign byte).
    public static func integer(bigEndian bytes: Data) -> Data {
        var v = [UInt8](bytes)
        while v.first == 0 { v.removeFirst() }
        if v.isEmpty || (v[0] & 0x80) != 0 {
            v.insert(0, at: 0)
        }
        return tlv(tag: 0x02, content: Data(v))
    }

    public static func integer(_ n: UInt64) -> Data {
        var bytes: [UInt8] = []
        var value = n
        repeat {
            bytes.insert(UInt8(value & 0xff), at: 0)
            value >>= 8
        } while value > 0
        return integer(bigEndian: Data(bytes))
    }

    public static func oid(_ dotted: String) -> Data {
        let parts = dotted.split(separator: ".").compactMap { UInt64($0) }
        precondition(parts.count >= 2, "OID needs at least two arcs")
        var body: [UInt8] = [UInt8(parts[0] * 40 + parts[1])]
        for part in parts.dropFirst(2) {
            var chunk: [UInt8] = [UInt8(part & 0x7f)]
            var p = part >> 7
            while p > 0 {
                chunk.append(UInt8(0x80 | (p & 0x7f)))
                p >>= 7
            }
            body.append(contentsOf: chunk.reversed())
        }
        return tlv(tag: 0x06, content: Data(body))
    }

    public static func null() -> Data { Data([0x05, 0x00]) }
    public static func utf8(_ s: String) -> Data { tlv(tag: 0x0c, content: Data(s.utf8)) }
    public static func printable(_ s: String) -> Data { tlv(tag: 0x13, content: Data(s.utf8)) }
    public static func octets(_ b: Data) -> Data { tlv(tag: 0x04, content: b) }
    public static func bits(_ b: Data) -> Data { tlv(tag: 0x03, content: Data([0]) + b) }

    /// [n] EXPLICIT / constructed context tag.
    public static func context(_ n: UInt8, content: Data) -> Data {
        tlv(tag: 0xa0 | n, content: content)
    }

    public static func utcTime(unixSeconds: TimeInterval) -> Data {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyMMddHHmmss'Z'"
        let text = formatter.string(from: Date(timeIntervalSince1970: unixSeconds))
        return tlv(tag: 0x17, content: Data(text.utf8))
    }

    // MARK: - Decoding

    public struct TLV: Equatable {
        public let tag: UInt8
        public let raw: Data
        public let content: Data
    }

    /// Reads one TLV; remaining bytes come back in `rest`.
    public static func read(_ data: Data) throws -> (tlv: TLV, rest: Data) {
        let bytes = [UInt8](data)
        guard bytes.count >= 2 else { throw DERError.truncated }
        let tag = bytes[0]
        let length: Int
        let header: Int
        if bytes[1] & 0x80 == 0 {
            length = Int(bytes[1])
            header = 2
        } else {
            let k = Int(bytes[1] & 0x7f)
            guard k != 0, k <= 4, bytes.count >= 2 + k else { throw DERError.badLength }
            var value = 0
            for i in 0..<k { value = (value << 8) | Int(bytes[2 + i]) }
            length = value
            header = 2 + k
        }
        let end = header + length
        guard end <= bytes.count else { throw DERError.truncated }
        let tlv = TLV(tag: tag,
                      raw: Data(bytes[0..<end]),
                      content: Data(bytes[header..<end]))
        return (tlv, Data(bytes[end...]))
    }

    public static func children(of content: Data) throws -> [TLV] {
        var out: [TLV] = []
        var rest = content
        while !rest.isEmpty {
            let (tlv, remaining) = try read(rest)
            out.append(tlv)
            rest = remaining
        }
        return out
    }

    /// UTCTime or GeneralizedTime as unix seconds, or nil if unreadable.
    public static func time(of tlv: TLV) -> TimeInterval? {
        guard var text = String(data: tlv.content, encoding: .utf8),
              text.hasSuffix("Z") else { return nil }
        text.removeLast()
        let year: Int
        let rest: String
        if tlv.tag == 0x17 {
            guard text.count >= 2, let y = Int(text.prefix(2)) else { return nil }
            year = y < 50 ? 2000 + y : 1900 + y
            rest = String(text.dropFirst(2))
        } else if tlv.tag == 0x18 {
            guard text.count >= 4, let y = Int(text.prefix(4)) else { return nil }
            year = y
            rest = String(text.dropFirst(4))
        } else {
            return nil
        }
        guard rest.count >= 10 else { return nil }
        var numbers: [Int] = []
        var index = rest.startIndex
        for _ in 0..<5 {
            let next = rest.index(index, offsetBy: 2)
            guard let value = Int(rest[index..<next]) else { return nil }
            numbers.append(value)
            index = next
        }
        var components = DateComponents()
        components.year = year
        components.month = numbers[0]
        components.day = numbers[1]
        components.hour = numbers[2]
        components.minute = numbers[3]
        components.second = numbers[4]
        components.timeZone = TimeZone(secondsFromGMT: 0)
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .current
        return calendar.date(from: components)?.timeIntervalSince1970
    }

    /// The parts of an X.509 certificate that signing needs.
    public struct CertInfo {
        public let serial: Data      // full INTEGER encoding
        public let issuer: Data      // full Name encoding
        public let subject: Data     // full Name encoding
        public let spki: Data        // full SubjectPublicKeyInfo encoding
        public let notBefore: TimeInterval
        public let notAfter: TimeInterval
    }

    public static func certInfo(der: Data) throws -> CertInfo {
        let (cert, _) = try read(der)
        let parts = try children(of: cert.content)
        guard parts.count >= 3 else { throw DERError.notCertificate }
        let tbs = try children(of: parts[0].content)
        let offset = (tbs.first?.tag == 0xa0) ? 1 : 0
        guard tbs.count >= offset + 6 else { throw DERError.shortCertificate }
        let validity = try children(of: tbs[offset + 3].content)
        func at(_ i: Int) -> TimeInterval {
            validity.count > i ? (time(of: validity[i]) ?? 0) : 0
        }
        return CertInfo(serial: tbs[offset].raw,
                        issuer: tbs[offset + 2].raw,
                        subject: tbs[offset + 4].raw,
                        spki: tbs[offset + 5].raw,
                        notBefore: at(0),
                        notAfter: at(1))
    }

    /// First value of the `dotted` OID inside a Name (2.5.4.3 = CN), as text.
    public static func nameValue(name: Data, oid dotted: String) -> String? {
        let want = oid(dotted)
        guard let (n, _) = try? read(name),
              let rdns = try? children(of: n.content) else { return nil }
        for rdn in rdns {
            guard let atvs = try? children(of: rdn.content) else { continue }
            for atv in atvs {
                guard let kv = try? children(of: atv.content), kv.count == 2,
                      kv[0].raw == want else { continue }
                return String(decoding: kv[1].content, as: UTF8.self)
            }
        }
        return nil
    }
}
