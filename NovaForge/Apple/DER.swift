import Foundation

/// Just enough DER for CSRs and certificates (port of der.py).
enum DER {
    struct Bad: Error, LocalizedError { let message: String; var errorDescription: String? { message } }

    static func length(_ n: Int) -> [UInt8] {
        if n < 0x80 { return [UInt8(n)] }
        var raw = [UInt8](); var v = n
        while v > 0 { raw.insert(UInt8(v & 0xFF), at: 0); v >>= 8 }
        return [0x80 | UInt8(raw.count)] + raw
    }
    static func tlv(_ tag: UInt8, _ content: Data) -> Data { Data([tag]) + Data(length(content.count)) + content }
    static func seq(_ parts: Data...) -> Data { tlv(0x30, parts.reduce(Data(), +)) }
    static func setOf(_ parts: Data...) -> Data { tlv(0x31, parts.reduce(Data(), +)) }

    static func integer(_ n: Int) -> Data {
        var raw = [UInt8](); var v = n
        repeat { raw.insert(UInt8(v & 0xFF), at: 0); v >>= 8 } while v > 0
        if raw[0] & 0x80 != 0 { raw.insert(0, at: 0) }
        return tlv(0x02, Data(raw))
    }
    static func oid(_ dotted: String) -> Data {
        let p = dotted.split(separator: ".").map { Int($0)! }
        var body = [UInt8(p[0] * 40 + p[1])]
        for var v in p.dropFirst(2) {
            var chunk = [UInt8(v & 0x7F)]; v >>= 7
            while v > 0 { chunk.append(0x80 | UInt8(v & 0x7F)); v >>= 7 }
            body += chunk.reversed()
        }
        return tlv(0x06, Data(body))
    }
    static let null = Data([0x05, 0x00])
    static func octets(_ b: Data) -> Data { tlv(0x04, b) }
    static func utcTime(_ unix: Int) -> Data {
        var cal = Calendar(identifier: .gregorian); cal.timeZone = TimeZone(identifier: "UTC")!
        let c = cal.dateComponents([.year, .month, .day, .hour, .minute, .second], from: Date(timeIntervalSince1970: TimeInterval(unix)))
        let text = String(format: "%02d%02d%02d%02d%02d%02dZ", (c.year ?? 2000) % 100, c.month ?? 1, c.day ?? 1, c.hour ?? 0, c.minute ?? 0, c.second ?? 0)
        return tlv(0x17, Data(text.utf8))
    }
    static func utf8(_ s: String) -> Data { tlv(0x0C, Data(s.utf8)) }
    static func printable(_ s: String) -> Data { tlv(0x13, Data(s.utf8)) }
    static func bits(_ b: Data) -> Data { tlv(0x03, Data([0]) + b) }
    static func ctx(_ n: UInt8, _ content: Data) -> Data { tlv(0xA0 | n, content) }

    // MARK: reader

    struct TLV { let tag: UInt8; let raw: Data; let content: Data }

    static func read(_ data: Data) throws -> (TLV, Data) {
        let b = [UInt8](data)
        guard b.count >= 2 else { throw Bad(message: "truncated DER") }
        var n: Int, header: Int
        if b[1] & 0x80 == 0 { n = Int(b[1]); header = 2 }
        else {
            let k = Int(b[1] & 0x7F)
            guard k > 0, k <= 4, b.count >= 2 + k else { throw Bad(message: "bad DER length") }
            n = b[2..<2 + k].reduce(0) { ($0 << 8) | Int($1) }; header = 2 + k
        }
        let end = header + n
        guard end <= b.count else { throw Bad(message: "truncated DER") }
        return (TLV(tag: b[0], raw: Data(b[0..<end]), content: Data(b[header..<end])), Data(b[end...]))
    }

    static func children(_ content: Data) throws -> [TLV] {
        var out = [TLV](); var rest = content
        while !rest.isEmpty { let (t, r) = try read(rest); out.append(t); rest = r }
        return out
    }

    /// UTCTime or GeneralizedTime as unix seconds.
    static func time(_ t: TLV) -> Int? {
        guard var text = String(data: t.content, encoding: .utf8), text.hasSuffix("Z") else { return nil }
        text.removeLast()
        let year: Int, rest: String
        if t.tag == 0x17, text.count >= 2, let y = Int(text.prefix(2)) { year = y < 50 ? 2000 + y : 1900 + y; rest = String(text.dropFirst(2)) }
        else if t.tag == 0x18, text.count >= 4, let y = Int(text.prefix(4)) { year = y; rest = String(text.dropFirst(4)) }
        else { return nil }
        let nums = stride(from: 0, to: 10, by: 2).compactMap { i -> Int? in
            guard rest.count >= i + 2 else { return nil }
            let a = rest.index(rest.startIndex, offsetBy: i); return Int(rest[a..<rest.index(a, offsetBy: 2)])
        }
        guard nums.count == 5 else { return nil }
        var c = DateComponents(); c.year = year; c.month = nums[0]; c.day = nums[1]; c.hour = nums[2]; c.minute = nums[3]; c.second = nums[4]
        var cal = Calendar(identifier: .gregorian); cal.timeZone = TimeZone(identifier: "UTC")!
        return cal.date(from: c).map { Int($0.timeIntervalSince1970) }
    }

    struct CertInfo { let serial: Data, issuer: Data, subject: Data, spki: Data; let notBefore: Int, notAfter: Int }

    static func certInfo(_ der: Data) throws -> CertInfo {
        let (cert, _) = try read(der)
        let parts = try children(cert.content)
        guard parts.count >= 3 else { throw Bad(message: "not a certificate") }
        let tbs = try children(parts[0].content)
        let off = (tbs.first?.tag == 0xA0) ? 1 : 0
        guard tbs.count >= off + 6 else { throw Bad(message: "short certificate") }
        let validity = try children(tbs[off + 3].content)
        func at(_ i: Int) -> Int { validity.count > i ? (time(validity[i]) ?? 0) : 0 }
        return CertInfo(serial: tbs[off].raw, issuer: tbs[off + 2].raw, subject: tbs[off + 4].raw, spki: tbs[off + 5].raw, notBefore: at(0), notAfter: at(1))
    }
}
