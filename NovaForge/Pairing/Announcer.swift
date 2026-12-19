import Foundation
import Darwin

/// One pairing: announce NovaForge as a pairable host, wait for Settings to tap "Pair with NovaForge",
/// run pair-setup, hand back the record. Port of pairing/announcer.py; the rules there each fixed a
/// real failure: fresh identity per pairing, TTL 120 s sent every second for 30 s then every 3 s,
/// goodbyes (TTL 0) when it ends and at the next start, the code made only when the device sends M1.
final class Announcer: @unchecked Sendable {
    enum State {
        case announcing, connected, code(String, tries: Int), wrong
        case paired(PairingRecord), failed(String), stopped
    }
    struct StartError: Error, LocalizedError { let message: String; var errorDescription: String? { message } }

    static let fastFor: TimeInterval = 30
    static let ttl: UInt32 = 120
    static let interval: TimeInterval = 3

    private let displayName: String
    private let dir: URL
    private let onState: (State) -> Void
    private let onLog: (String) -> Void

    private let lock = NSLock()
    private var stopFlag = false
    private var finished = false
    private var tries = 0
    private var ways: [Way] = []
    private var listener: Int32 = -1
    private var ann: MDNS.Announcement?
    private var identity = HostIdentity.generate()
    private var started = Date()
    private struct Prepared { let code: String; let salt: Data; let server: SRPServer }
    private let prepCond = NSCondition()
    private var prepared: Prepared?
    private var preparing = false

    init(displayName: String, directory: URL, onState: @escaping (State) -> Void, onLog: @escaping (String) -> Void) {
        self.displayName = displayName; self.dir = directory; self.onState = onState; self.onLog = onLog
    }

    private var isStopped: Bool { lock.lock(); defer { lock.unlock() }; return stopFlag }
    var anySent: Bool { ways.contains { $0.sent > 0 } }
    var sendErrors: String { ways.map(\.lastError).filter { !$0.isEmpty }.joined(separator: "; ") }

    // MARK: start

    func start() throws {
        sweep()
        let net = NetInfo.discover()
        guard net.ip != nil else { throw StartError(message: "Pairing needs Wi-Fi: join Wi-Fi and try again.") }
        for kind in Way.defaults {
            let w = Way(kind, net: net)
            do { try w.open(); ways.append(w) } catch { onLog("way \(kind.rawValue) not used: \(error.localizedDescription)") }
        }
        guard !ways.isEmpty else { throw StartError(message: "no way to announce on this network") }

        identity = HostIdentity.generate()
        let (fd, port) = try Announcer.listen()
        listener = fd
        let label = "novaforge-" + String(identity.identifier.lowercased().replacingOccurrences(of: "-", with: "").prefix(8)) + ".local"
        ann = MDNS.Announcement(service: HostIdentity.serviceType + ".local", instance: identity.identifier, host: label,
                                addresses: [net.ip!], port: port, txt: identity.txt(name: displayName))
        remember()
        started = Date()
        onLog("announcing “\(displayName)” on port \(port) through \(ways.map(\.id).joined(separator: ", ")); A \(net.ip!), TTL \(Announcer.ttl) s")
        onState(.announcing)
        prepareInBackground()
        let t = Thread { [self] in loop() }
        t.name = "novaforge.announcer"; t.start()
    }

    func stop() { lock.lock(); stopFlag = true; lock.unlock() }

    /// TCP listener on every address (dual-stack), random port 49200…61199.
    private static func listen() throws -> (Int32, UInt16) {
        var lastErr = ""
        for _ in 0..<30 {
            let port = UInt16.random(in: 49200...61199)
            for family in [AF_INET6, AF_INET] {
                let fd = socket(family, SOCK_STREAM, 0)
                if fd < 0 { continue }
                var on: Int32 = 1
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, socklen_t(MemoryLayout<Int32>.size))
                var rc: Int32
                if family == AF_INET6 {
                    var off: Int32 = 0
                    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, socklen_t(MemoryLayout<Int32>.size))
                    var a = sockaddr_in6()
                    a.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size); a.sin6_family = sa_family_t(AF_INET6)
                    a.sin6_port = port.bigEndian; a.sin6_addr = in6addr_any
                    rc = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) } }
                } else {
                    var a = sockaddr_in()
                    a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); a.sin_family = sa_family_t(AF_INET)
                    a.sin_port = port.bigEndian; a.sin_addr.s_addr = INADDR_ANY
                    rc = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
                }
                if rc == 0, Darwin.listen(fd, 4) == 0 {
                    _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
                    return (fd, port)
                }
                lastErr = String(cString: strerror(errno))
                Darwin.close(fd)
            }
        }
        throw StartError(message: "cannot listen: \(lastErr)")
    }

    // MARK: loop

    private func sendAll(ttl: UInt32) {
        guard let packet = ann?.packet(ttl: ttl) else { return }
        for w in ways {
            let before = w.failed
            if let err = w.send(packet), before == 0 { onLog("way \(w.id): \(err)") }
        }
    }

    private func loop() {
        var due = Date.distantPast
        while !isStopped {
            let now = Date()
            if now >= due {
                sendAll(ttl: Announcer.ttl)
                due = now.addingTimeInterval(now.timeIntervalSince(started) < Announcer.fastFor ? 1 : Announcer.interval)
            }
            var pfd = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
            guard poll(&pfd, 1, 200) > 0 else { continue }
            var storage = sockaddr_storage(); var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let conn = withUnsafeMutablePointer(to: &storage) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(listener, $0, &len) } }
            if conn < 0 { continue }
            _ = fcntl(conn, F_SETFL, fcntl(conn, F_GETFL) & ~O_NONBLOCK)
            var tv = timeval(tv_sec: 300, tv_usec: 0)
            setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            var nosig: Int32 = 1
            setsockopt(conn, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout<Int32>.size))
            onLog("the device connected")
            onState(.connected)
            let t = Thread { [self] in session(conn) }
            t.name = "novaforge.session"; t.start()
        }
        close()
    }

    // The SRP setup (3072-bit powers) is slow, and the device gives up if M2 is late: so it is made ahead of
    // time, while we wait for the device, and again after every use.
    private func prepareInBackground() {
        prepCond.lock()
        if preparing || prepared != nil { prepCond.unlock(); return }
        preparing = true; prepCond.unlock()
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            let code = String(format: "%06d", Int.random(in: 0..<1_000_000))
            let salt = Crypto.randomBytes(16)
            let t0 = Date()
            let server = SRPServer(salt: salt, code: code)
            onLog("SRP ready in \(Int(Date().timeIntervalSince(t0) * 1000)) ms")
            prepCond.lock(); prepared = Prepared(code: code, salt: salt, server: server); preparing = false
            prepCond.broadcast(); prepCond.unlock()
        }
    }

    private func takePrepared() -> (String, Data, SRPServer) {
        prepCond.lock()
        if prepared == nil && !preparing { prepCond.unlock(); prepareInBackground(); prepCond.lock() }
        while prepared == nil { prepCond.wait(until: Date().addingTimeInterval(60)) ; if prepared == nil && !preparing { break } }
        let p = prepared
        prepared = nil
        prepCond.unlock()
        prepareInBackground()
        if let p { return (p.code, p.salt, p.server) }
        let code = String(format: "%06d", Int.random(in: 0..<1_000_000)); let salt = Crypto.randomBytes(16)
        return (code, salt, SRPServer(salt: salt, code: code))
    }

    private func issue() -> (String, Data, SRPServer) {
        let next = takePrepared()
        lock.lock(); tries += 1; let n = tries; lock.unlock()
        onLog("pairing code made (try \(n))")
        onState(.code(next.0, tries: n))
        return next
    }

    private func session(_ conn: Int32) {
        let host = PairableHost(fd: conn, identity: identity, name: displayName, log: onLog)
        do {
            let peer = try host.accept(next: issue)
            let record = PairingRecord(host: identity, peer: peer)
            onLog("paired with \(peer.name) (\(peer.model)) in \(Int(Date().timeIntervalSince(started))) s")
            lock.lock(); finished = true; lock.unlock()
            onState(.paired(record))
            stop()
        } catch PairError.wrongCode {
            onLog("wrong code typed on the device; the next try gets a new one")
            onState(.wrong)
        } catch {
            onLog("connection ended: \(error.localizedDescription)")
            if !isStopped { onState(.announcing) }
        }
        Darwin.close(conn)
    }

    // MARK: the end

    private func close() {
        sendAll(ttl: 0); sendAll(ttl: 0)
        for w in ways { w.close() }
        if listener >= 0 { Darwin.close(listener); listener = -1 }
        forget()
        onLog("announcement withdrawn")
        lock.lock(); let done = finished; lock.unlock()
        if !done { onState(.stopped) }
    }

    // MARK: what an earlier run left announced

    private var liveURL: URL { dir.appendingPathComponent("live.json") }

    private func remember() {
        if let a = ann, let d = try? JSONEncoder().encode(a) { try? d.write(to: liveURL) }
    }
    private func forget() { try? FileManager.default.removeItem(at: liveURL) }

    private func sweep() {
        guard let d = try? Data(contentsOf: liveURL), let a = try? JSONDecoder().decode(MDNS.Announcement.self, from: d) else { return }
        let net = NetInfo.discover()
        for kind in Way.defaults {
            let w = Way(kind, net: net)
            guard (try? w.open()) != nil else { continue }
            w.send(a.packet(ttl: 0)); w.send(a.packet(ttl: 0)); w.close()
        }
        forget()
        onLog("withdrew an announcement left by an earlier run")
    }
}
