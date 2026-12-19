import Darwin
import Foundation

/// Is the loopback tunnel up?
///
/// Both tunnel apps the user can use for this (the WireGuard app
/// with NovaForge's config, and the other VPN app built for the
/// same job) put the phone on the 10.7.0.0/24 loopback network:
/// the phone itself is 10.7.0.10 (or another 10.7.0.x) and the
/// device services answer at 10.7.0.1 through a utun interface.
/// So "connected" is detected two independent ways:
///
/// 1. getifaddrs: a utun/ipsec interface holding a 10.7.0.x IPv4
///    address (or pointing at 10.7.0.1 as its destination).
/// 2. Route probe: a UDP "connect" to 10.7.0.1 (sends nothing)
///    whose local address comes back as 10.7.0.x — that only
///    happens when the tunnel route is installed.
///
/// Either one saying yes counts as connected. This is a heuristic:
/// it proves the loopback addressing/route exists, not that a
/// packet round-trip through the tunnel works — the real proof is
/// Connect to Phone succeeding. The UI therefore says "Connected"
/// for the tunnel itself, exactly like the status row the user
/// asked for, and device-link state is shown separately.
public enum TunnelStatus {

    public struct Result {
        public let connected: Bool
        /// e.g. "10.7.0.10 on utun3", for logs/detail text.
        public let detail: String
        public init(connected: Bool, detail: String) {
            self.connected = connected
            self.detail = detail
        }
    }

    public static func check() -> Result {
        if let found: String = interfaceAddress() {
            return Result(connected: true, detail: found)
        }
        if let local: String = routeLocalAddress() {
            return Result(connected: true,
                          detail: "\(local) routes to 10.7.0.1")
        }
        return Result(connected: false, detail: "No 10.7.0.x tunnel")
    }

    // MARK: - getifaddrs scan

    private static func interfaceAddress() -> String? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0,
              let first: UnsafeMutablePointer<ifaddrs> = head else {
            return nil
        }
        defer { freeifaddrs(first) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry: UnsafeMutablePointer<ifaddrs> = cursor {
            let iface: ifaddrs = entry.pointee
            cursor = iface.ifa_next
            guard let namePointer = iface.ifa_name,
                  let addrPointer = iface.ifa_addr else {
                continue
            }
            let name: String = String(cString: namePointer)
            guard name.hasPrefix("utun") || name.hasPrefix("ipsec")
            else { continue }
            guard Int32(addrPointer.pointee.sa_family) == AF_INET
            else { continue }
            let sin: sockaddr_in = addrPointer.withMemoryRebound(
                to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let addr: String = ipv4String(
                UInt32(bigEndian: sin.sin_addr.s_addr))
            if addr.hasPrefix("10.7.0.") {
                return "\(addr) on \(name)"
            }
            // Point-to-point tunnels sometimes carry the peer as the
            // destination address instead of a local 10.7.0.x.
            if let dstPointer = iface.ifa_dstaddr,
               Int32(dstPointer.pointee.sa_family) == AF_INET {
                let dst: sockaddr_in = dstPointer.withMemoryRebound(
                    to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let dstAddr: String = ipv4String(
                    UInt32(bigEndian: dst.sin_addr.s_addr))
                if dstAddr == "10.7.0.1" {
                    return "\(name) points at 10.7.0.1"
                }
            }
        }
        return nil
    }

    // MARK: - Route probe

    /// Local address the system would send from towards 10.7.0.1,
    /// when that address is inside the tunnel network.
    private static func routeLocalAddress() -> String? {
        let fd: Int32 = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }
        var dest = sockaddr_in()
        dest.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dest.sin_family = sa_family_t(AF_INET)
        dest.sin_port = UInt16(9).bigEndian
        dest.sin_addr = in_addr(s_addr: inet_addr("10.7.0.1"))
        let connected: Int32 = withUnsafePointer(to: &dest) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { return nil }
        var local = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named: Int32 =
            withUnsafeMutablePointer(to: &local) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(
                        fd, $0, &length)
                }
            }
        guard named == 0 else { return nil }
        let addr: String = ipv4String(
            UInt32(bigEndian: local.sin_addr.s_addr))
        return addr.hasPrefix("10.7.0.") ? addr : nil
    }

    private static func ipv4String(_ value: UInt32) -> String {
        "\((value >> 24) & 0xff).\((value >> 16) & 0xff)."
            + "\((value >> 8) & 0xff).\(value & 0xff)"
    }
}
