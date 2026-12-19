import Combine
import CryptoKit
import Darwin
import Foundation

/// WireGuard loopback server for the on-device developer services.
/// The WireGuard app connects to 127.0.0.1:51820, sends packets for 10.7.0.1
/// into the tunnel, and this server hands each packet straight back with
/// source/destination addresses swapped, so to the iPhone 10.7.0.1 behaves
/// like a computer that is itself.
/// Protocol: Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s.
/// Port of: wgloop.py
/// NOTE: this Swift version has not been compiled/tested yet;
/// the handshake logic was ported line by line from the Python version.
public final class WGLoop: ObservableObject {
    public static let bindHost = "127.0.0.1"
    public static let bindPort: UInt16 = 51820

    // em_proxy's shipped keys (the SideStore loopback config). These are
    // not personal keys; every SideStore-style install ships the same ones.
    private static let serverPrivate = Data(base64Encoded:
        "UI+sCDEketXDq6vOAidLe0mYiHogMh1TA2zg3CqlxEA=")!
    private static let clientPublic = Data(base64Encoded:
        "ow01dGyrgRSrjln9bGb6fx0FwY5XKSVMTaoKQ2GDSkM=")!

    private static let construction = Data("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8)
    private static let identifier = Data("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8)
    private static let labelMAC1 = Data("mac1----".utf8)

    /// Client config to import into the WireGuard app, exactly as the
    /// original `client_config()` returned.
    public static let clientConfig = """
    [Interface]
    PrivateKey = AIIeeUDvk3NeAFJ9BWCQvPJize/9WZibMnGJ/0rt5k4=
    Address = 10.7.0.10/24

    [Peer]
    PublicKey = kHDoekeYhBvfW9a9UQ+UCmpbG423eejTjcjW+DT+JF0=
    AllowedIPs = 10.7.0.1/32
    Endpoint = 127.0.0.1:51820
    PersistentKeepalive = 25

    """

    @Published public private(set) var isRunning = false
    @Published public private(set) var packets = 0
    /// Completed WireGuard handshakes since launch. Zero while the
    /// tunnel is on means the handshake never reached this server
    /// (app suspended, or the config was not imported).
    @Published public private(set) var handshakes = 0
    @Published public private(set) var lastError: String?

    public var onLog: ((String) -> Void)?

    private let serverKey: Curve25519.KeyAgreement.PrivateKey
    private let serverPublic: Data
    private var sessions: [UInt32: Session] = [:]
    private var sessionOrder: [UInt32] = []
    private var socketFD: Int32 = -1
    private var dataPacketsSeen = 0
    private let queue = DispatchQueue(label: "novaforge.wgloop")
    private var shouldRun = false

    private final class Session {
        let recvKey: Data
        let sendKey: Data
        let theirIndex: UInt32
        var sendCounter: UInt64 = 0
        init(recvKey: Data, sendKey: Data, theirIndex: UInt32) {
            self.recvKey = recvKey
            self.sendKey = sendKey
            self.theirIndex = theirIndex
        }
    }

    public init() {
        // The shipped key is always a valid 32 bytes.
        serverKey = try! Curve25519.KeyAgreement.PrivateKey(
            rawRepresentation: Self.serverPrivate)
        serverPublic = serverKey.publicKey.rawRepresentation
    }

    // MARK: - Noise helpers

    private func hash(_ parts: Data...) -> Data {
        Blake2s.hash(parts.reduce(Data(), +))
    }

    private func kdf(_ n: Int, key: Data, data: Data) -> [Data] {
        let t0 = Blake2s.hmac(key: key, data: data)
        var out: [Data] = []
        var prev = Data()
        for i in 1...n {
            prev = Blake2s.hmac(key: t0, data: prev + Data([UInt8(i)]))
            out.append(prev)
        }
        return out
    }

    private func mac(key: Data, data: Data) -> Data {
        Blake2s.hash(data, key: key, digestSize: 16)
    }

    private func nonce(counter: UInt64) -> Data {
        var data = Data(repeating: 0, count: 4)
        for i in 0..<8 {
            data.append(UInt8((counter >> UInt64(8 * i)) & 0xff))
        }
        return data
    }

    private func readLE32(_ data: Data, at offset: Int) -> UInt32 {
        let b = [UInt8](data)
        return UInt32(b[offset]) | UInt32(b[offset + 1]) << 8
            | UInt32(b[offset + 2]) << 16 | UInt32(b[offset + 3]) << 24
    }

    private func readLE64(_ data: Data, at offset: Int) -> UInt64 {
        let b = [UInt8](data)
        var value: UInt64 = 0
        for i in 0..<8 { value |= UInt64(b[offset + i]) << UInt64(8 * i) }
        return value
    }

    private func appendLE32(_ data: inout Data, _ value: UInt32) {
        for i in 0..<4 { data.append(UInt8((value >> UInt32(8 * i)) & 0xff)) }
    }

    private func appendLE64(_ data: inout Data, _ value: UInt64) {
        for i in 0..<8 { data.append(UInt8((value >> UInt64(8 * i)) & 0xff)) }
    }

    // MARK: - Handshake

    private func handleInitiation(_ msg: Data) -> Data? {
        guard msg.count == 148 else { return nil }
        let expectedMAC = mac(key: hash(Self.labelMAC1, serverPublic),
                              data: msg.prefix(116))
        guard expectedMAC == msg.subdata(in: 116..<132) else { return nil }

        let theirIndex = readLE32(msg, at: 4)
        let epubI = msg.subdata(in: 8..<40)
        var c = hash(Self.construction)
        var h = hash(hash(c, Self.identifier), serverPublic)
        c = kdf(1, key: c, data: epubI)[0]
        h = hash(h, epubI)

        guard let shared1 = try? CryptoHelpers.x25519Shared(
            privateKey: serverKey, peerPublic: epubI) else { return nil }
        var keys = kdf(2, key: c, data: shared1)
        c = keys[0]
        guard let spubI = try? CryptoHelpers.chachaOpen(
            key: keys[1], nonce: nonce(counter: 0),
            sealed: msg.subdata(in: 40..<88), aad: h) else { return nil }
        guard spubI == Self.clientPublic else {
            onLog?("wg: handshake from an unknown key")
            return nil
        }
        h = hash(h, msg.subdata(in: 40..<88))

        guard let shared2 = try? CryptoHelpers.x25519Shared(
            privateKey: serverKey, peerPublic: spubI) else { return nil }
        keys = kdf(2, key: c, data: shared2)
        c = keys[0]
        guard (try? CryptoHelpers.chachaOpen(
            key: keys[1], nonce: nonce(counter: 0),
            sealed: msg.subdata(in: 88..<116), aad: h)) != nil else { return nil }
        h = hash(h, msg.subdata(in: 88..<116))

        // Response
        let ephemeral = CryptoHelpers.x25519Pair()
        let epubR = ephemeral.publicKey
        c = kdf(1, key: c, data: epubR)[0]
        h = hash(h, epubR)
        guard let shared3 = try? CryptoHelpers.x25519Shared(
            privateKey: ephemeral.privateKey, peerPublic: epubI),
              let shared4 = try? CryptoHelpers.x25519Shared(
            privateKey: ephemeral.privateKey, peerPublic: spubI) else { return nil }
        c = kdf(1, key: c, data: shared3)[0]
        c = kdf(1, key: c, data: shared4)[0]
        let kdf3 = kdf(3, key: c, data: Data(repeating: 0, count: 32))
        c = kdf3[0]
        let tau = kdf3[1]
        h = hash(h, tau)
        guard let empty = try? CryptoHelpers.chachaSeal(
            key: kdf3[2], nonce: nonce(counter: 0), plaintext: Data(), aad: h)
        else { return nil }

        let myIndex = UInt32.random(in: UInt32.min...UInt32.max)
        var body = Data([2, 0, 0, 0])
        appendLE32(&body, myIndex)
        appendLE32(&body, theirIndex)
        body.append(epubR)
        body.append(empty)
        var response = body
        response.append(mac(key: hash(Self.labelMAC1, spubI), data: body))
        response.append(Data(repeating: 0, count: 16))

        let transport = kdf(2, key: c, data: Data())
        sessions[myIndex] = Session(recvKey: transport[0], sendKey: transport[1],
                                    theirIndex: theirIndex)
        sessionOrder.append(myIndex)
        while sessionOrder.count > 2 {
            sessions.removeValue(forKey: sessionOrder.removeFirst())
        }
        return response
    }

    // MARK: - Data packets

    private func handleData(_ msg: Data) -> Data? {
        guard msg.count >= 32 else { return nil }
        let myIndex = readLE32(msg, at: 4)
        guard let session = sessions[myIndex] else { return nil }
        let counter = readLE64(msg, at: 8)
        guard let plain = try? CryptoHelpers.chachaOpen(
            key: session.recvKey, nonce: nonce(counter: counter),
            sealed: msg.dropFirst(16)) else { return nil }
        if plain.isEmpty { return nil }  // keepalive
        let bytes = [UInt8](plain)
        guard bytes[0] >> 4 == 4, bytes.count >= 20 else { return nil }  // IPv4 only
        let total = Int(bytes[2]) << 8 | Int(bytes[3])
        var pkt = Array(bytes[0..<(total >= 20 && total <= bytes.count ? total : bytes.count)])
        let src = Array(pkt[12..<16])
        pkt[12..<16] = pkt[16..<20]
        pkt[16..<20] = src[...]
        while pkt.count % 16 != 0 { pkt.append(0) }

        let sendCounter = session.sendCounter
        session.sendCounter += 1
        guard let sealed = try? CryptoHelpers.chachaSeal(
            key: session.sendKey, nonce: nonce(counter: sendCounter),
            plaintext: Data(pkt)) else { return nil }
        var out = Data([4, 0, 0, 0])
        appendLE32(&out, session.theirIndex)
        appendLE64(&out, sendCounter)
        out.append(sealed)
        return out
    }

    public func handle(_ msg: Data) -> Data? {
        guard let type = msg.first else { return nil }
        switch type {
        case 1:
            let response = handleInitiation(msg)
            if response != nil {
                DispatchQueue.main.async { self.handshakes += 1 }
                onLog?("wg: handshake complete, tunnel peer is live")
            } else {
                onLog?("wg: handshake initiation not accepted "
                       + "(\(msg.count) bytes)")
            }
            return response
        case 4:
            DispatchQueue.main.async { self.packets += 1 }
            dataPacketsSeen += 1
            if dataPacketsSeen == 1 || dataPacketsSeen % 200 == 0 {
                onLog?("wg: tunnel data packets: \(dataPacketsSeen)")
            }
            return handleData(msg)
        default: return nil
        }
    }

    // MARK: - UDP socket (127.0.0.1:51820)

    /// True when the loopback is listening. If the port is already
    /// taken, our own server (or the same loopback from another
    /// tool) is already holding it, so that counts as running and
    /// is not shown as an error.
    @discardableResult
    public func start() -> Bool {
        if isRunning { return true }
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else {
            lastError = "socket() failed: \(String(cString: strerror(errno)))"
            return false
        }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = Self.bindPort.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr(Self.bindHost))
        let bindResult = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else {
            let bindError = errno
            close(fd)
            if bindError == EADDRINUSE {
                isRunning = true
                lastError = nil
                onLog?("wg: loopback already listening on "
                       + "\(Self.bindHost):\(Self.bindPort)")
                return true
            }
            lastError = "cannot listen on \(Self.bindHost):\(Self.bindPort): "
                + String(cString: strerror(bindError))
            onLog?("wg: \(lastError ?? "")")
            return false
        }
        var timeout = timeval(tv_sec: 0, tv_usec: 500_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   socklen_t(MemoryLayout<timeval>.size))
        socketFD = fd
        shouldRun = true
        isRunning = true
        lastError = nil
        onLog?("wg: loopback listening on \(Self.bindHost):\(Self.bindPort)")
        queue.async { [weak self] in self?.runLoop(fd: fd) }
        return true
    }

    public func stop() {
        shouldRun = false
        if socketFD >= 0 {
            close(socketFD)
            socketFD = -1
        }
        isRunning = false
    }

    private func runLoop(fd: Int32) {
        var buffer = [UInt8](repeating: 0, count: 2048)
        while shouldRun {
            var source = sockaddr_storage()
            var sourceLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let received = withUnsafeMutablePointer(to: &source) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(fd, &buffer, buffer.count, 0, $0, &sourceLength)
                }
            }
            if received < 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK { continue }
                break
            }
            let message = Data(buffer[0..<received])
            guard let out = handle(message) else { continue }
            _ = withUnsafePointer(to: &source) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { dest in
                    out.withUnsafeBytes { raw in
                        sendto(fd, raw.baseAddress, out.count, 0, dest, sourceLength)
                    }
                }
            }
        }
    }
}
