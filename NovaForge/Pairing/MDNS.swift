import Foundation
import Darwin

/// mDNS announcement of the pairable host (RFC 6762/6763). Port of pairing/mdns.py.
enum MDNS {
    static let port: UInt16 = 5353
    static let typeA: UInt16 = 1, typePTR: UInt16 = 12, typeTXT: UInt16 = 16, typeAAAA: UInt16 = 28, typeSRV: UInt16 = 33

    static func name(_ n: String) -> Data {
        var out = Data()
        for label in n.split(separator: ".", omittingEmptySubsequences: true) {
            let raw = Array(String(label).utf8.prefix(63))
            out.append(UInt8(raw.count)); out.append(contentsOf: raw)
        }
        out.append(0)
        return out
    }

    private static func be16(_ v: UInt16) -> Data { Data([UInt8(v >> 8), UInt8(v & 0xFF)]) }
    private static func be32(_ v: UInt32) -> Data { Data([UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]) }

    static func record(_ owner: String, _ kind: UInt16, _ rdata: Data, ttl: UInt32, unique: Bool = false) -> Data {
        name(owner) + be16(kind) + be16(1 | (unique ? 0x8000 : 0)) + be32(ttl) + be16(UInt16(rdata.count)) + rdata
    }

    struct Announcement: Codable {
        var service: String      // _remotepairing-pairable-host._tcp.local
        var instance: String     // the host identity's identifier
        var host: String         // <label>.local
        var addresses: [String]
        var port: UInt16
        var txt: [[String]]      // [[key, value]]

        var full: String { "\(instance).\(service)" }

        func packet(ttl: UInt32) -> Data {
            var txtData = Data()
            for kv in txt {
                let entry = Array("\(kv[0])=\(kv[1])".utf8.prefix(255))
                txtData.append(UInt8(entry.count)); txtData.append(contentsOf: entry)
            }
            let srv = be16(0) + be16(0) + be16(port) + MDNS.name(host)
            var records = [
                MDNS.record(service, typePTR, MDNS.name(full), ttl: ttl),
                MDNS.record(full, typeSRV, srv, ttl: ttl, unique: true),
                MDNS.record(full, typeTXT, txtData, ttl: ttl, unique: true),
            ]
            for ip in addresses {
                var a = in_addr()
                if inet_pton(AF_INET, ip, &a) == 1 {
                    let raw = withUnsafeBytes(of: &a) { Data($0) }
                    records.append(MDNS.record(host, typeA, raw, ttl: ttl, unique: true))
                }
            }
            // id 0, flags 0x8400 (response, authoritative), 0 questions, N answers, 0 authority, 0 additional
            let header = be16(0) + be16(0x8400) + be16(0) + be16(UInt16(records.count)) + be16(0) + be16(0)
            return records.reduce(header) { $0 + $1 }
        }
    }
}
