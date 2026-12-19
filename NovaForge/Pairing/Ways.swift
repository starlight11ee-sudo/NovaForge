import Foundation
import Darwin

/// The ways an announcement reaches this device's own mDNSResponder (see ways.py for why):
/// a datagram to the Wi-Fi address, to the subnet broadcast, or to en0's IPv6 link-local, port 5353.
/// Multicast is refused for apps without the entitlement; these three are what iOS lets through.
final class Way {
    enum Kind: String { case uniWifi = "uni-wifi", bcSubnet = "bc-subnet", uni6 = "uni6" }
    static let defaults: [Kind] = [.uniWifi, .bcSubnet, .uni6]

    let kind: Kind
    private let net: NetInfo
    private var fd: Int32 = -1
    private var dest4: [sockaddr_in] = []
    private var dest6: [sockaddr_in6] = []
    private(set) var sent = 0
    private(set) var failed = 0
    private(set) var lastError = ""

    struct Unavailable: Error, LocalizedError { let reason: String; var errorDescription: String? { reason } }

    init(_ kind: Kind, net: NetInfo) { self.kind = kind; self.net = net }

    var id: String { kind.rawValue }

    private static func addr4(_ ip: String) -> sockaddr_in? {
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); a.sin_family = sa_family_t(AF_INET)
        a.sin_port = MDNS.port.bigEndian
        return inet_pton(AF_INET, ip, &a.sin_addr) == 1 ? a : nil
    }
    private static func addr6(_ ip: String, scope: UInt32) -> sockaddr_in6? {
        var a = sockaddr_in6()
        a.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size); a.sin6_family = sa_family_t(AF_INET6)
        a.sin6_port = MDNS.port.bigEndian; a.sin6_scope_id = scope
        return inet_pton(AF_INET6, ip, &a.sin6_addr) == 1 ? a : nil
    }

    func open() throws {
        switch kind {
        case .uniWifi:
            guard let ip = net.ip, let a = Way.addr4(ip) else { throw Unavailable(reason: "no Wi-Fi IPv4 address") }
            dest4 = [a]
        case .bcSubnet:
            guard let b = net.broadcast, let a = Way.addr4(b) else { throw Unavailable(reason: "no broadcast address") }
            dest4 = [a]
        case .uni6:
            guard let l = net.v6LinkLocal, net.ifindex != 0, let a = Way.addr6(l, scope: net.ifindex) else {
                throw Unavailable(reason: "no IPv6 link-local address")
            }
            dest6 = [a]
        }
        fd = socket(kind == .uni6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw Unavailable(reason: "socket: \(String(cString: strerror(errno)))") }
        if kind == .bcSubnet {
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, socklen_t(MemoryLayout<Int32>.size))
        }
    }

    /// Sends to every destination; returns the first error text, if any.
    @discardableResult
    func send(_ data: Data) -> String? {
        guard fd >= 0 else { return "closed" }
        var first: String?
        func record(_ r: Int) {
            if r < 0 {
                failed += 1
                let e = "\(String(cString: strerror(errno))) (\(errno))"
                lastError = e; if first == nil { first = e }
            } else { sent += 1 }
        }
        data.withUnsafeBytes { raw in
            for var d in dest4 {
                let r = withUnsafePointer(to: &d) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        sendto(fd, raw.baseAddress, raw.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                record(r)
            }
            for var d in dest6 {
                let r = withUnsafePointer(to: &d) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        sendto(fd, raw.baseAddress, raw.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                    }
                }
                record(r)
            }
        }
        return first
    }

    func close() { if fd >= 0 { Darwin.close(fd); fd = -1 } }
}
