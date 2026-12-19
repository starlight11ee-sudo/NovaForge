import Foundation
import Darwin

/// This device's Wi-Fi, read with getifaddrs (the Python tool parsed `ifconfig`).
struct NetInfo {
    var iface = "en0"
    var ip: String?
    var broadcast: String?
    var ifindex: UInt32 = 0
    var v6LinkLocal: String?
    var v6Global: [String] = []

    static func discover() -> NetInfo {
        var info = NetInfo()
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return info }
        defer { freeifaddrs(head) }

        var chosenName: String?
        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = p {
            defer { p = cur.pointee.ifa_next }
            guard let sa = cur.pointee.ifa_addr else { continue }
            let name = String(cString: cur.pointee.ifa_name)
            if name == "lo0" || name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("pdp_ip") { continue }
            let flags = Int32(cur.pointee.ifa_flags)
            guard flags & IFF_UP != 0 else { continue }

            if sa.pointee.sa_family == sa_family_t(AF_INET) {
                let addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                let ipText = ntop(AF_INET, addr)
                if ipText.hasPrefix("169.254.") || ipText.hasPrefix("127.") { continue }
                guard chosenName == nil || name == "en0" else { continue }
                var mask = in_addr(s_addr: UInt32(0xFFFF_FF00).bigEndian)
                if let nm = cur.pointee.ifa_netmask {
                    mask = nm.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                }
                let bcast = in_addr(s_addr: addr.s_addr | ~mask.s_addr)
                chosenName = name
                info.iface = name; info.ip = ipText; info.broadcast = ntop(AF_INET, bcast)
            }
        }

        info.ifindex = if_nametoindex(info.iface)

        p = first
        while let cur = p {
            defer { p = cur.pointee.ifa_next }
            guard let sa = cur.pointee.ifa_addr, sa.pointee.sa_family == sa_family_t(AF_INET6) else { continue }
            guard String(cString: cur.pointee.ifa_name) == info.iface else { continue }
            let a = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
            let text = ntop(AF_INET6, a)
            if text == "::1" { continue }
            if text.lowercased().hasPrefix("fe80") { if info.v6LinkLocal == nil { info.v6LinkLocal = text } }
            else { info.v6Global.append(text) }
        }
        return info
    }

    private static func ntop<T>(_ family: Int32, _ addr: T) -> String {
        var a = addr
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        _ = withUnsafePointer(to: &a) { inet_ntop(family, $0, &buf, socklen_t(buf.count)) }
        return String(cString: buf)
    }
}
