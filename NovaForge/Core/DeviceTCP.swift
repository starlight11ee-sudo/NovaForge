import Darwin
import Foundation

/// TCP for the device link, in the two forms the original uses:
///
/// 1. `DeviceSocket` — a plain blocking POSIX TCP client. This is how the
///    app reaches the device's own RemotePairing service at 10.7.0.1
///    (the WireGuard loopback hands the packets back to this iPhone):
///    the pair-verify control channel and the TLS-PSK tunnel socket are
///    ordinary OS sockets. POSIX sockets (the WGLoop.swift pattern) were
///    chosen over the Network framework because every protocol above
///    this layer is a blocking byte stream with its own framing, and
///    because `shutdown()` on a socket is the reliable way to unblock a
///    pending read from another thread when the session is closed.
///
/// 2. `DeviceTCPStack` / `DeviceTCPConnection` — a small userspace TCP
///    over IPv6, enough for outbound connections through the CDTunnel
///    (a byte stream of raw IPv6 packets inside TLS-PSK). The RSD
///    service ports live inside that tunnel, so no OS socket can reach
///    them; this stack speaks TCP to them itself.
///    Scope, as the original: active open, in-order delivery with an
///    out-of-order queue, our window fixed at 64 KiB (window scale
///    option with shift 0), the peer's window scaled as its SYN-ACK
///    says (RFC 7323), at most 1 MiB in flight, MSS from the tunnel MTU
///    (at most 8192 - 60) and the SYN-ACK, timer-based retransmission
///    of the oldest unacknowledged segment with exponential back-off.
///
/// Port of: device/tcp.py (stack) plus the socket calls session.py and
/// rppairing.py made through Python's socket module.
/// NOTE: not compiled/tested yet; ported line by line from the Python.
public struct DeviceTCPError: Error, CustomStringConvertible {
    public let message: String
    /// True when the failure is a timeout rather than a refusal/reset,
    /// so callers can tell "nothing answered" from "port closed".
    public let isTimeout: Bool
    public init(_ message: String, isTimeout: Bool = false) {
        self.message = message
        self.isTimeout = isTimeout
    }
    public var description: String { message }
}

private func deviceErrnoText() -> String {
    String(cString: strerror(errno))
}

/// One blocking TCP connection to 10.7.0.1 (or any IPv4 literal).
/// Safe to close from another thread: `close()` shuts the socket down
/// first, which wakes a thread blocked in `readExact`/`writeAll`.
public final class DeviceSocket {
    private var fd: Int32
    private let lock = NSLock()

    private init(fd: Int32) {
        self.fd = fd
    }

    public var isClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return fd < 0
    }

    /// Connects with a timeout (non-blocking connect + poll, then back
    /// to blocking mode). Throws DeviceTCPError; `isTimeout` marks the
    /// "nothing answered" case.
    public static func connect(host: String, port: UInt16,
                               timeout: TimeInterval) throws -> DeviceSocket {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw DeviceTCPError("socket() failed: \(deviceErrnoText())")
        }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one,
                   socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one,
                   socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr(host))
        guard addr.sin_addr.s_addr != 0xFFFF_FFFF else {
            Darwin.close(fd)
            throw DeviceTCPError("bad device address \(host)")
        }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let result = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if result != 0 {
            if errno != EINPROGRESS {
                let text = deviceErrnoText()
                Darwin.close(fd)
                throw DeviceTCPError("\(host):\(port): \(text)")
            }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let ready = poll(&pfd, 1, Int32(max(0, timeout) * 1000))
            if ready == 0 {
                Darwin.close(fd)
                throw DeviceTCPError(
                    "\(host):\(port) did not answer (is VPN connected?)",
                    isTimeout: true)
            }
            if ready < 0 {
                let text = deviceErrnoText()
                Darwin.close(fd)
                throw DeviceTCPError("\(host):\(port): \(text)")
            }
            var soError: Int32 = 0
            var soLength = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soLength)
            if soError != 0 {
                let text = String(cString: strerror(soError))
                Darwin.close(fd)
                throw DeviceTCPError("\(host):\(port): \(text)")
            }
        }
        _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
        return DeviceSocket(fd: fd)
    }

    /// Read/write timeouts for the blocking calls (nil = wait forever,
    /// as the tunnel socket does once it is up).
    public func setTimeouts(read: TimeInterval?, write: TimeInterval?) {
        lock.lock()
        let current = fd
        lock.unlock()
        guard current >= 0 else { return }
        var readValue = Self.makeTimeval(read)
        setsockopt(current, SOL_SOCKET, SO_RCVTIMEO, &readValue,
                   socklen_t(MemoryLayout<timeval>.size))
        var writeValue = Self.makeTimeval(write)
        setsockopt(current, SOL_SOCKET, SO_SNDTIMEO, &writeValue,
                   socklen_t(MemoryLayout<timeval>.size))
    }

    private static func makeTimeval(_ seconds: TimeInterval?) -> timeval {
        guard let seconds = seconds, seconds > 0 else {
            return timeval(tv_sec: 0, tv_usec: 0)
        }
        let whole = Int(seconds)
        let micros = Int32((seconds - Double(whole)) * 1_000_000)
        return timeval(tv_sec: whole, tv_usec: micros)
    }

    /// Exactly `count` bytes, or throws (closed / timeout / OS error).
    public func readExact(_ count: Int) throws -> Data {
        if count == 0 { return Data() }
        var out = Data()
        out.reserveCapacity(count)
        while out.count < count {
            let chunk = try recvSome(count - out.count)
            if chunk.isEmpty {
                throw DeviceTCPError("the device closed the connection")
            }
            out.append(chunk)
        }
        return out
    }

    /// One recv: up to `maxCount` bytes; empty Data means the peer
    /// closed. Throws on timeout and other OS errors.
    public func recvSome(_ maxCount: Int) throws -> Data {
        lock.lock()
        let current = fd
        lock.unlock()
        guard current >= 0 else {
            throw DeviceTCPError("connection closed")
        }
        let wanted = min(maxCount, 256 * 1024)
        var buffer = [UInt8](repeating: 0, count: wanted)
        while true {
            let received = recv(current, &buffer, wanted, 0)
            if received > 0 {
                return Data(buffer[0..<received])
            }
            if received == 0 {
                return Data()
            }
            if errno == EINTR { continue }
            if errno == EAGAIN || errno == EWOULDBLOCK {
                throw DeviceTCPError("the device did not answer in time",
                                     isTimeout: true)
            }
            throw DeviceTCPError(deviceErrnoText())
        }
    }

    public func writeAll(_ data: Data) throws {
        lock.lock()
        let current = fd
        lock.unlock()
        guard current >= 0 else {
            throw DeviceTCPError("connection closed")
        }
        var sent = 0
        while sent < data.count {
            let remaining = data.count - sent
            let offset = sent
            let written = data.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return send(current, base.advanced(by: offset), remaining, 0)
            }
            if written > 0 {
                sent += written
                continue
            }
            if written < 0 && errno == EINTR { continue }
            if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                throw DeviceTCPError("the device stopped taking data",
                                     isTimeout: true)
            }
            throw DeviceTCPError(written < 0 ? deviceErrnoText()
                                             : "the device closed the connection")
        }
    }

    /// Shutdown + close; unblocks any pending read/write on this socket.
    public func close() {
        lock.lock()
        let current = fd
        fd = -1
        lock.unlock()
        if current >= 0 {
            shutdown(current, SHUT_RDWR)
            Darwin.close(current)
        }
    }

    /// Whether a UDP datagram from a port P to host:P comes back to the
    /// socket that sent it: the WireGuard loopback hands every IPv4
    /// packet for 10.7.0.1 back to the device with source and
    /// destination address swapped, ports unchanged; without the VPN
    /// nothing comes back. Port of session.py `udp_echo`.
    public static func udpEcho(host: String, data: Data,
                               wait: TimeInterval) -> Bool {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        var bound = false
        var port: UInt16 = 0
        for _ in 0..<8 {
            port = UInt16(49152 + Int(arc4random_uniform(16383)))
            if port == 62078 { continue }
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            addr.sin_addr = in_addr(s_addr: inet_addr("0.0.0.0"))
            let result = withUnsafePointer(to: &addr) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if result == 0 {
                bound = true
                break
            }
        }
        guard bound else { return false }
        var dest = sockaddr_in()
        dest.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dest.sin_family = sa_family_t(AF_INET)
        dest.sin_port = port.bigEndian
        dest.sin_addr = in_addr(s_addr: inet_addr(host))
        let connected = withUnsafePointer(to: &dest) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { return false }
        // Connected, so that only what comes from host:port is received.
        let sent = data.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return send(fd, base, data.count, 0)
        }
        guard sent == data.count else { return false }
        var timeout = Self.makeTimeval(wait)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   socklen_t(MemoryLayout<timeval>.size))
        var got = Data()
        var buffer = [UInt8](repeating: 0, count: 256)
        let bufferCount = buffer.count
        while true {
            let received = recv(fd, &buffer, bufferCount, 0)
            if received <= 0 { return false }
            got.append(contentsOf: buffer[0..<received])
            if got.range(of: data) != nil { return true }
        }
    }
}

// MARK: - Userspace TCP over IPv6 (inside the CDTunnel)

private let deviceTCPFlagFIN: UInt8 = 0x01
private let deviceTCPFlagSYN: UInt8 = 0x02
private let deviceTCPFlagRST: UInt8 = 0x04
private let deviceTCPFlagPSH: UInt8 = 0x08
private let deviceTCPFlagACK: UInt8 = 0x10
private let deviceTCPOurWindow: UInt16 = 65535
private let deviceTCPSendBuffer = 1 << 20
private let deviceTCPSendWindow = 1 << 20  // bytes in flight at most
private let deviceTCPDefaultMSS = 1220     // IPv6 minimum MTU minus headers

private func deviceTCPLess(_ a: UInt32, _ b: UInt32) -> Bool {
    ((a &- b) & 0xFFFF_FFFF) >= 0x8000_0000
}

private func deviceTCPLessOrEqual(_ a: UInt32, _ b: UInt32) -> Bool {
    a == b || deviceTCPLess(a, b)
}

/// RFC 1071 checksum over `data` (an odd length padded with a zero).
private func deviceTCPChecksum(_ data: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    var at = 0
    while at + 1 < data.count {
        sum += UInt32(data[at]) << 8 | UInt32(data[at + 1])
        if sum > 0xFFFF_0000 { sum = (sum & 0xFFFF) + (sum >> 16) }
        at += 2
    }
    if at < data.count {
        sum += UInt32(data[at]) << 8
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16)
    }
    return UInt16(~sum & 0xFFFF)
}

private func deviceTCPOption(_ options: ArraySlice<UInt8>,
                             kind: UInt8) -> [UInt8]? {
    let bytes = [UInt8](options)
    var at = 0
    while at < bytes.count {
        let k = bytes[at]
        if k == 0 { return nil }
        if k == 1 {
            at += 1
            continue
        }
        if at + 1 >= bytes.count { return nil }
        let n = Int(bytes[at + 1])
        if n < 2 || at + n > bytes.count { return nil }
        if k == kind {
            return Array(bytes[(at + 2)..<(at + n)])
        }
        at += n
    }
    return nil
}

/// Bytes written but not yet acknowledged; acknowledged bytes are
/// dropped by moving a start offset, compacted only past half.
private final class DeviceTCPSendBuffer {
    private var buf: [UInt8] = []
    private var start = 0

    var count: Int { buf.count - start }

    func range(_ a: Int, _ b: Int) -> [UInt8] {
        Array(buf[(start + a)..<(start + b)])
    }

    func push(_ data: Data) {
        buf.append(contentsOf: [UInt8](data))
    }

    func consume(_ n: Int) {
        start += min(n, count)
        if start == buf.count {
            buf.removeAll()
            start = 0
        } else if start > 256 * 1024 && start * 2 > buf.count {
            buf.removeFirst(start)
            start = 0
        }
    }
}

private final class DeviceTCPConnState {
    let localPort: UInt16
    let remotePort: UInt16
    let iss: UInt32
    var established = false
    var sndUna: UInt32
    var sndNxt: UInt32
    var rcvNxt: UInt32 = 0
    var peerWindow = 65535
    var peerShift = 0
    var mss = deviceTCPDefaultMSS
    let out = DeviceTCPSendBuffer()
    var ooo: [UInt32: [UInt8]] = [:]
    var rto = 0.4
    var retransmitAt: Double
    var synDeadline: Double
    var finSent = false
    var finReceived = false
    var closing: Double?
    var incoming: [UInt8] = []
    var incomingStart = 0
    var eof = false
    var error: String?

    init(localPort: UInt16, remotePort: UInt16, iss: UInt32, now: Double) {
        self.localPort = localPort
        self.remotePort = remotePort
        self.iss = iss
        self.sndUna = iss
        self.sndNxt = iss &+ 1
        self.retransmitAt = now + 1
        self.synDeadline = now + 10
    }

    var incomingCount: Int { incoming.count - incomingStart }

    func inFlight() -> Int {
        min(Int(sndNxt &- sndUna), out.count)
    }
}

/// One TCP connection through the tunnel (thread-safe for one reader
/// and one writer). All calls block; use them off the main thread.
public final class DeviceTCPConnection {
    private let stack: DeviceTCPStack
    fileprivate let state: DeviceTCPConnState

    fileprivate init(stack: DeviceTCPStack, state: DeviceTCPConnState) {
        self.stack = stack
        self.state = state
    }

    /// Queues `data`; waits while 1 MiB or more is not yet acknowledged.
    public func writeAll(_ data: Data, timeout: TimeInterval = 120) throws {
        try stack.writeAll(state, data: data, timeout: timeout)
    }

    public func readExact(_ count: Int,
                          timeout: TimeInterval = 60) throws -> Data {
        try stack.readExact(state, count: count, timeout: timeout)
    }

    public func close() {
        stack.closeConnection(state)
    }
}

/// The stack bound to one tunnel. `send` puts a raw IPv6 packet on the
/// link (it must not block: the tunnel writer queues it); `deliver`
/// takes one from it. `mtu` is the tunnel's (CDTunnel handshake).
/// One condition guards every connection; a ticker retransmits.
public final class DeviceTCPStack {
    private let local: [UInt8]   // 16-byte addresses
    private let remote: [UInt8]
    private let maxMSS: Int
    private let sendPacket: (Data) -> Void
    private let condition = NSCondition()
    private var conns: [UInt16: DeviceTCPConnState] = [:]
    private var down: String?
    private var stopped = false

    public init(local: Data, remote: Data, mtu: Int,
                send: @escaping (Data) -> Void) {
        self.local = [UInt8](local)
        self.remote = [UInt8](remote)
        self.maxMSS = min(max(mtu, 1280), 8192) - 60
        self.sendPacket = send
        DispatchQueue.global(qos: .utility).async { [weak self] in
            while true {
                Thread.sleep(forTimeInterval: 0.05)
                guard let stack = self else { return }
                if !stack.tick() { return }
            }
        }
    }

    private static func now() -> Double {
        ProcessInfo.processInfo.systemUptime
    }

    // MARK: Sending (condition lock held)

    private func segment(_ c: DeviceTCPConnState, flags: UInt8,
                         seq: UInt32, payload: [UInt8] = [],
                         options: [UInt8] = []) {
        let headerLen = 20 + options.count
        let ack: UInt32 = (flags & deviceTCPFlagACK) != 0 ? c.rcvNxt : 0
        var tcp: [UInt8] = []
        tcp.reserveCapacity(headerLen + payload.count)
        tcp.append(UInt8(c.localPort >> 8))
        tcp.append(UInt8(c.localPort & 0xFF))
        tcp.append(UInt8(c.remotePort >> 8))
        tcp.append(UInt8(c.remotePort & 0xFF))
        Self.appendBE32(&tcp, seq)
        Self.appendBE32(&tcp, ack)
        tcp.append(UInt8((headerLen / 4) << 4))
        tcp.append(flags)
        tcp.append(UInt8(deviceTCPOurWindow >> 8))
        tcp.append(UInt8(deviceTCPOurWindow & 0xFF))
        tcp.append(contentsOf: [0, 0, 0, 0])  // checksum, urgent pointer
        tcp.append(contentsOf: options)
        tcp.append(contentsOf: payload)
        var pseudo = local
        pseudo.append(contentsOf: remote)
        Self.appendBE32(&pseudo, UInt32(tcp.count))
        Self.appendBE32(&pseudo, 6)
        pseudo.append(contentsOf: tcp)
        let checksum = deviceTCPChecksum(pseudo)
        tcp[16] = UInt8(checksum >> 8)
        tcp[17] = UInt8(checksum & 0xFF)
        var packet: [UInt8] = [0x60, 0, 0, 0,
                               UInt8(tcp.count >> 8),
                               UInt8(tcp.count & 0xFF), 6, 64]
        packet.append(contentsOf: local)
        packet.append(contentsOf: remote)
        packet.append(contentsOf: tcp)
        sendPacket(Data(packet))
    }

    private static func appendBE32(_ out: inout [UInt8], _ value: UInt32) {
        out.append(UInt8((value >> 24) & 0xFF))
        out.append(UInt8((value >> 16) & 0xFF))
        out.append(UInt8((value >> 8) & 0xFF))
        out.append(UInt8(value & 0xFF))
    }

    /// MSS (our receive size: the tunnel's) and window scale 0, which
    /// lets the peer scale its own window.
    private func synOptions() -> [UInt8] {
        [2, 4, UInt8(maxMSS >> 8), UInt8(maxMSS & 0xFF), 1, 3, 3, 0]
    }

    private func sendAck(_ c: DeviceTCPConnState) {
        if c.established {
            segment(c, flags: deviceTCPFlagACK, seq: c.sndNxt)
        }
    }

    private func pump(_ c: DeviceTCPConnState) {
        if !c.established { return }
        var sent = c.inFlight()
        var seq = c.sndNxt
        let window = min(c.peerWindow, deviceTCPSendWindow)
        var moved = false
        while sent < c.out.count {
            let room = window - sent
            if room <= 0 { break }
            let n = min(c.out.count - sent, c.mss, room)
            segment(c, flags: deviceTCPFlagACK | deviceTCPFlagPSH, seq: seq,
                    payload: c.out.range(sent, sent + n))
            seq = seq &+ UInt32(n)
            sent += n
            moved = true
        }
        if moved {
            c.sndNxt = seq
            c.retransmitAt = Self.now() + c.rto
        }
    }

    private func fail(_ c: DeviceTCPConnState, why: String) {
        if conns[c.localPort] === c {
            conns.removeValue(forKey: c.localPort)
        }
        c.error = why
        condition.broadcast()
    }

    // MARK: Public operations

    public func connect(port: UInt16,
                        timeout: TimeInterval = 15) throws -> DeviceTCPConnection {
        condition.lock()
        defer { condition.unlock() }
        if let down = down {
            throw DeviceTCPError(down)
        }
        var localPort: UInt16 = 0
        while true {
            localPort = UInt16(40000 + Int(arc4random_uniform(20000)))
            if conns[localPort] == nil { break }
        }
        let issBytes = [UInt8](CryptoMore.randomData(count: 4))
        let iss = UInt32(issBytes[0]) << 24 | UInt32(issBytes[1]) << 16
            | UInt32(issBytes[2]) << 8 | UInt32(issBytes[3])
        let c = DeviceTCPConnState(localPort: localPort, remotePort: port,
                                   iss: iss, now: Self.now())
        conns[localPort] = c
        segment(c, flags: deviceTCPFlagSYN, seq: c.iss,
                options: synOptions())
        let end = Self.now() + timeout
        while !c.established {
            if let error = c.error {
                throw DeviceTCPError(error)
            }
            let left = end - Self.now()
            if left <= 0 {
                conns.removeValue(forKey: localPort)
                throw DeviceTCPError(
                    "TCP connection to port \(port) timed out",
                    isTimeout: true)
            }
            _ = condition.wait(
                until: Date(timeIntervalSinceNow: min(left, 1)))
        }
        return DeviceTCPConnection(stack: self, state: c)
    }

    fileprivate func writeAll(_ c: DeviceTCPConnState, data: Data,
                              timeout: TimeInterval) throws {
        condition.lock()
        defer { condition.unlock() }
        if let error = c.error {
            throw DeviceTCPError(error)
        }
        if !c.established || c.closing != nil {
            throw DeviceTCPError("connection closed")
        }
        c.out.push(data)
        pump(c)
        let end = Self.now() + timeout
        while c.out.count >= deviceTCPSendBuffer && c.error == nil {
            let left = end - Self.now()
            if left <= 0 {
                throw DeviceTCPError("the device stopped taking data",
                                     isTimeout: true)
            }
            _ = condition.wait(
                until: Date(timeIntervalSinceNow: min(left, 1)))
        }
        if let error = c.error {
            throw DeviceTCPError(error)
        }
    }

    fileprivate func readExact(_ c: DeviceTCPConnState, count: Int,
                               timeout: TimeInterval) throws -> Data {
        condition.lock()
        defer { condition.unlock() }
        while c.incomingCount < count {
            // Waits until more than the current count is in; the
            // deadline restarts whenever data arrives (as the
            // original's `_more` does), so `timeout` bounds silence,
            // not the whole read.
            let have = c.incomingCount
            let end = Self.now() + timeout
            while c.incomingCount <= have {
                if let error = c.error {
                    throw DeviceTCPError(error)
                }
                if c.eof {
                    throw DeviceTCPError("the device closed the connection")
                }
                let left = end - Self.now()
                if left <= 0 {
                    throw DeviceTCPError(
                        "the device did not answer in time", isTimeout: true)
                }
                _ = condition.wait(
                    until: Date(timeIntervalSinceNow: min(left, 1)))
            }
        }
        let out = Data(c.incoming[c.incomingStart..<(c.incomingStart + count)])
        c.incomingStart += count
        if c.incomingStart == c.incoming.count {
            c.incoming.removeAll()
            c.incomingStart = 0
        } else if c.incomingStart > 256 * 1024
                    && c.incomingStart * 2 > c.incoming.count {
            c.incoming.removeFirst(c.incomingStart)
            c.incomingStart = 0
        }
        return out
    }

    fileprivate func closeConnection(_ c: DeviceTCPConnState) {
        condition.lock()
        closeLocked(c)
        condition.unlock()
    }

    /// FIN once everything written has been acknowledged (or after 15 s).
    private func closeLocked(_ c: DeviceTCPConnState) {
        if conns[c.localPort] !== c { return }
        if !c.established {
            conns.removeValue(forKey: c.localPort)
            return
        }
        if c.closing == nil {
            c.closing = Self.now()
        }
        if c.out.count == 0 || Self.now() - (c.closing ?? 0) > 15 {
            if !c.finSent {
                c.finSent = true
                segment(c, flags: deviceTCPFlagFIN | deviceTCPFlagACK,
                        seq: c.sndNxt)
            }
            conns.removeValue(forKey: c.localPort)
            if c.error == nil { c.error = "connection closed" }
            condition.broadcast()
        }
    }

    /// The tunnel is gone: fail every connection and stop the ticker.
    /// Also the session-close path — pending reads/writes wake at once.
    public func linkDown(_ why: String) {
        condition.lock()
        for c in Array(conns.values) {
            fail(c, why: why)
        }
        if down == nil { down = why }
        stopped = true
        condition.broadcast()
        condition.unlock()
    }

    // MARK: Receiving

    public func deliver(_ packet: Data) {
        let p = [UInt8](packet)
        if p.count < 40 || p[0] >> 4 != 6 { return }
        if Array(p[24..<40]) != local { return }
        var next = p[6]
        var at = 40
        while next == 0 || next == 43 || next == 44 || next == 60 {
            // Extension headers before TCP.
            if p.count < at + 8 { return }
            let current = next
            next = p[at]
            at += current == 44 ? 8 : (Int(p[at + 1]) + 1) * 8
        }
        if next != 6 || p.count < at + 20 { return }
        let t = Array(p[at...])
        let src = UInt16(t[0]) << 8 | UInt16(t[1])
        let dst = UInt16(t[2]) << 8 | UInt16(t[3])
        let seq = Self.readBE32(t, 4)
        let ack = Self.readBE32(t, 8)
        let offset = Int(t[12] >> 4) * 4
        let flags = t[13]
        let window = Int(UInt16(t[14]) << 8 | UInt16(t[15]))
        if offset < 20 || t.count < offset { return }
        let payload = Array(t[offset...])

        condition.lock()
        defer { condition.unlock() }
        guard let c = conns[dst], c.remotePort == src else { return }
        if flags & deviceTCPFlagRST != 0 {
            fail(c, why: "the device reset the connection")
            return
        }
        if !c.established {
            if flags & deviceTCPFlagSYN != 0
                && flags & deviceTCPFlagACK != 0
                && ack == (c.iss &+ 1) {
                if let mss = deviceTCPOption(t[20..<offset], kind: 2),
                   mss.count == 2 {
                    let value = Int(UInt16(mss[0]) << 8 | UInt16(mss[1]))
                    c.mss = min(max(value, 536), maxMSS)
                }
                if let shift = deviceTCPOption(t[20..<offset], kind: 3),
                   !shift.isEmpty {
                    c.peerShift = min(Int(shift[0]), 14)
                } else {
                    c.peerShift = 0
                }
                c.sndUna = ack
                c.rcvNxt = seq &+ 1
                c.peerWindow = window
                c.established = true
                sendAck(c)
                condition.broadcast()
            }
            return
        }
        if flags & deviceTCPFlagACK != 0
            && deviceTCPLessOrEqual(c.sndUna, ack)
            && deviceTCPLessOrEqual(ack, c.sndNxt) {
            let acked = Int(ack &- c.sndUna)
            c.out.consume(acked)
            c.sndUna = ack
            if acked > 0 {
                c.rto = 0.4
                c.retransmitAt = Self.now() + c.rto
            }
            c.peerWindow = window << c.peerShift
            if c.out.count < deviceTCPSendBuffer {
                condition.broadcast()
            }
            if c.closing != nil && c.out.count == 0 {
                closeLocked(c)
                return
            }
        }
        var needAck = false
        if !payload.isEmpty {
            needAck = true
            if seq == c.rcvNxt {
                c.rcvNxt = c.rcvNxt &+ UInt32(payload.count)
                c.incoming.append(contentsOf: payload)
                while !c.ooo.isEmpty {
                    guard let s = c.ooo.keys.min(by: {
                        ($0 &- c.rcvNxt) < ($1 &- c.rcvNxt)
                    }) else { break }
                    if s == c.rcvNxt {
                        let data = c.ooo.removeValue(forKey: s) ?? []
                        c.rcvNxt = c.rcvNxt &+ UInt32(data.count)
                        c.incoming.append(contentsOf: data)
                    } else if deviceTCPLess(s, c.rcvNxt) {
                        c.ooo.removeValue(forKey: s)
                    } else {
                        break
                    }
                }
                condition.broadcast()
            } else if deviceTCPLess(c.rcvNxt, seq) {
                c.ooo[seq] = payload
            }
        }
        if flags & deviceTCPFlagFIN != 0
            && (seq &+ UInt32(payload.count)) == c.rcvNxt
            && !c.finReceived {
            c.rcvNxt = c.rcvNxt &+ 1
            c.finReceived = true
            c.eof = true
            condition.broadcast()
            needAck = true
        }
        if needAck {
            sendAck(c)
        }
        pump(c)
    }

    private static func readBE32(_ bytes: [UInt8], _ at: Int) -> UInt32 {
        UInt32(bytes[at]) << 24 | UInt32(bytes[at + 1]) << 16
            | UInt32(bytes[at + 2]) << 8 | UInt32(bytes[at + 3])
    }

    /// One ticker pass; returns false when the stack is stopped.
    private func tick() -> Bool {
        condition.lock()
        defer { condition.unlock() }
        if stopped { return false }
        let now = Self.now()
        for c in Array(conns.values) {
            if c.closing != nil {
                closeLocked(c)
                if conns[c.localPort] !== c { continue }
            }
            if !c.established {
                if now > c.synDeadline {
                    fail(c, why: "the device did not answer the TCP "
                         + "connection (service port closed?)")
                } else if now >= c.retransmitAt {
                    segment(c, flags: deviceTCPFlagSYN, seq: c.iss,
                            options: synOptions())
                    c.retransmitAt = now + 1
                }
                continue
            }
            let inFlight = c.inFlight()
            if inFlight > 0 && now >= c.retransmitAt {
                segment(c, flags: deviceTCPFlagACK | deviceTCPFlagPSH,
                        seq: c.sndUna,
                        payload: c.out.range(0, min(inFlight, c.mss)))
                c.rto = min(c.rto * 2, 4.0)
                c.retransmitAt = now + c.rto
            } else if inFlight < c.out.count {
                pump(c)
            }
        }
        return true
    }
}

/// Splits a byte stream into IPv6 packets (the CDTunnel payload).
public final class DeviceIPv6Reassembler {
    private var buf: [UInt8] = []
    private var start = 0

    public init() {}

    public func push(_ data: Data) -> [Data] {
        buf.append(contentsOf: [UInt8](data))
        var out: [Data] = []
        while buf.count - start >= 40 {
            let total = 40 + (Int(buf[start + 4]) << 8 | Int(buf[start + 5]))
            if buf.count - start < total { break }
            out.append(Data(buf[start..<(start + total)]))
            start += total
        }
        if start == buf.count {
            buf.removeAll()
            start = 0
        } else if start > 256 * 1024 {
            buf.removeFirst(start)
            start = 0
        }
        return out
    }
}
