import CryptoKit
import Foundation

/// TLS 1.2 with a pre-shared key (RFC 4279), the two suites iOS offers
/// on the RemotePairing tunnel: TLS_PSK_WITH_AES_256_CBC_SHA384
/// (0x00AF, preferred) and TLS_PSK_WITH_AES_128_CBC_SHA (0x008C).
/// Empty PSK identity; the PSK is the X25519 secret from pair-verify.
/// Client side only. The halves can be used from two threads at once
/// (the tunnel reads and writes side by side).
///
/// Why hand-rolled instead of the Network framework: NWProtocolTLS
/// does expose a PSK entry point (`sec_protocol_options_add_pre_shared_key`),
/// but the CBC PSK suites above are not among the cipher suites its
/// TLS stack negotiates, and there is no way to test that from here —
/// if the suite is refused the tunnel simply never comes up. The
/// original is a small, proven, hand-rolled client, and every
/// primitive it needs (AES-CBC via CryptoMore, HMAC/hash via
/// CryptoKit) is already in the tree, so this is a faithful port of
/// that client. Compile safety and wire fidelity both win.
///
/// Port of: device/tls_psk.py
/// NOTE: not compiled/tested yet; ported line by line from the Python.
public struct DeviceTLSError: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

private enum DeviceTLSHash {
    case sha1
    case sha256
    case sha384

    var digestSize: Int {
        switch self {
        case .sha1: return 20
        case .sha256: return 32
        case .sha384: return 48
        }
    }

    func digest(_ data: Data) -> Data {
        switch self {
        case .sha1:
            return Data(Insecure.SHA1.hash(data: data))
        case .sha256:
            return Data(SHA256.hash(data: data))
        case .sha384:
            return Data(SHA384.hash(data: data))
        }
    }

    func hmac(key: Data, data: Data) -> Data {
        switch self {
        case .sha1:
            return Data(HMAC<Insecure.SHA1>.authenticationCode(
                for: data, using: SymmetricKey(data: key)))
        case .sha256:
            return Data(HMAC<SHA256>.authenticationCode(
                for: data, using: SymmetricKey(data: key)))
        case .sha384:
            return Data(HMAC<SHA384>.authenticationCode(
                for: data, using: SymmetricKey(data: key)))
        }
    }
}

private struct DeviceTLSSuite {
    let keyLength: Int
    let macHash: DeviceTLSHash
    let prfHash: DeviceTLSHash
}

private let deviceTLSSuites: [UInt16: DeviceTLSSuite] = [
    0x00AF: DeviceTLSSuite(keyLength: 32, macHash: .sha384, prfHash: .sha384),
    0x008C: DeviceTLSSuite(keyLength: 16, macHash: .sha1, prfHash: .sha256),
]

private let deviceTLSVersion: [UInt8] = [0x03, 0x03]
private let deviceTLSContentCCS: UInt8 = 20
private let deviceTLSContentAlert: UInt8 = 21
private let deviceTLSContentHandshake: UInt8 = 22
private let deviceTLSContentData: UInt8 = 23
private let deviceTLSMaxPlaintext = 16384

private let deviceTLSAlertNames: [Int: String] = [
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
    40: "handshake_failure", 47: "illegal_parameter",
    51: "decrypt_error", 70: "protocol_version", 80: "internal_error",
    115: "unknown_psk_identity",
]

/// TLS PRF P_hash.
private func deviceTLSPHash(_ hash: DeviceTLSHash, secret: Data,
                            seed: Data, count: Int) -> Data {
    var out = Data()
    var a = hash.hmac(key: secret, data: seed)
    while out.count < count {
        out.append(hash.hmac(key: secret, data: a + seed))
        a = hash.hmac(key: secret, data: a)
    }
    return out.prefix(count)
}

private func deviceTLSPSKPremaster(_ psk: Data) -> Data {
    var out = Data()
    out.append(UInt8(psk.count >> 8))
    out.append(UInt8(psk.count & 0xFF))
    out.append(Data(repeating: 0, count: psk.count))
    out.append(UInt8(psk.count >> 8))
    out.append(UInt8(psk.count & 0xFF))
    out.append(psk)
    return out
}

private func deviceTLSRecord(kind: UInt8, body: Data) -> Data {
    var out = Data([kind])
    out.append(contentsOf: deviceTLSVersion)
    out.append(UInt8(body.count >> 8))
    out.append(UInt8(body.count & 0xFF))
    out.append(body)
    return out
}

private func deviceTLSHandshakeMsg(kind: UInt8, body: Data) -> Data {
    var out = Data([kind,
                    UInt8((body.count >> 16) & 0xFF),
                    UInt8((body.count >> 8) & 0xFF),
                    UInt8(body.count & 0xFF)])
    out.append(body)
    return out
}

private func deviceTLSAlertText(_ payload: Data) -> String {
    let bytes = [UInt8](payload)
    let code = bytes.count > 1 ? Int(bytes[1]) : -1
    let name = deviceTLSAlertNames[code] ?? "alert"
    return "TLS \(name) (\(bytes))"
}

private func deviceTLSConstantTimeEqual(_ a: Data, _ b: Data) -> Bool {
    if a.count != b.count { return false }
    let left = [UInt8](a)
    let right = [UInt8](b)
    var diff: UInt8 = 0
    for i in 0..<left.count {
        diff |= left[i] ^ right[i]
    }
    return diff == 0
}

/// One direction's keys: MAC-then-encrypt CBC with a random IV per
/// record (TLS 1.2 explicit IV).
private final class DeviceTLSKeys {
    let suite: DeviceTLSSuite
    let macKey: Data
    let key: Data
    var seq: UInt64 = 0

    init(suite: DeviceTLSSuite, macKey: Data, key: Data) {
        self.suite = suite
        self.macKey = macKey
        self.key = key
    }

    private func mac(kind: UInt8, plain: Data) -> Data {
        var head = Data()
        for i in (0..<8).reversed() {
            head.append(UInt8((seq >> UInt64(8 * i)) & 0xFF))
        }
        head.append(kind)
        head.append(contentsOf: deviceTLSVersion)
        head.append(UInt8(plain.count >> 8))
        head.append(UInt8(plain.count & 0xFF))
        return suite.macHash.hmac(key: macKey, data: head + plain)
    }

    /// `data` as records of `kind`.
    func seal(kind: UInt8, data: Data) throws -> Data {
        var out = Data()
        var at = 0
        while at < data.count {
            let end = min(at + deviceTLSMaxPlaintext, data.count)
            let plain = data.subdata(in: at..<end)
            let tag = mac(kind: kind, plain: plain)
            seq += 1
            let padded = (plain.count + tag.count) / 16 * 16 + 16
            let pad = padded - plain.count - tag.count
            let iv = CryptoMore.randomData(count: 16)
            var block = plain
            block.append(tag)
            block.append(Data(repeating: UInt8(pad - 1), count: pad))
            let sealed = try CryptoMore.aesCBC(key: key, iv: iv,
                                               data: block, encrypt: true)
            var record = Data([kind])
            record.append(contentsOf: deviceTLSVersion)
            let length = 16 + padded
            record.append(UInt8(length >> 8))
            record.append(UInt8(length & 0xFF))
            record.append(iv)
            record.append(sealed)
            out.append(record)
            at = end
        }
        return out
    }

    func open(kind: UInt8, body: Data) throws -> Data {
        if body.count < 32 || body.count % 16 != 0 {
            throw DeviceTLSError("malformed TLS record")
        }
        let iv = body.subdata(in: 0..<16)
        let data = try CryptoMore.aesCBC(
            key: key, iv: iv,
            data: body.subdata(in: 16..<body.count), encrypt: false)
        let bytes = [UInt8](data)
        let pad = Int(bytes[bytes.count - 1]) + 1
        if pad + suite.macHash.digestSize > bytes.count
            || !bytes[(bytes.count - pad)...].allSatisfy({
                $0 == UInt8(pad - 1)
            }) {
            throw DeviceTLSError("bad TLS padding")
        }
        let n = bytes.count - pad - suite.macHash.digestSize
        let plain = Data(bytes[0..<n])
        let tag = Data(bytes[n..<(n + suite.macHash.digestSize)])
        if !deviceTLSConstantTimeEqual(tag, mac(kind: kind, plain: plain)) {
            throw DeviceTLSError("TLS record MAC mismatch")
        }
        seq += 1
        return plain
    }
}

/// A TLS-PSK connection over a DeviceSocket. `read()` and `write()`
/// may run on two threads at once (the tunnel does exactly that);
/// each half serializes itself.
public final class DeviceTLSConnection {
    private let socket: DeviceSocket
    private let readerKeys: DeviceTLSKeys
    private let writerKeys: DeviceTLSKeys
    private let writeLock = NSLock()

    private init(socket: DeviceSocket, readerKeys: DeviceTLSKeys,
                 writerKeys: DeviceTLSKeys) {
        self.socket = socket
        self.readerKeys = readerKeys
        self.writerKeys = writerKeys
    }

    /// The next non-empty application-data payload. Throws
    /// DeviceTLSError (alerts included) or DeviceTCPError.
    public func read() throws -> Data {
        while true {
            let (kind, body) = try Self.readRecord(socket)
            if kind == deviceTLSContentAlert {
                throw DeviceTLSError(deviceTLSAlertText(body))
            }
            if kind == deviceTLSContentData
                || kind == deviceTLSContentHandshake {
                let plain = try readerKeys.open(kind: kind, body: body)
                if kind == deviceTLSContentData && !plain.isEmpty {
                    return plain
                }
            }
        }
    }

    public func write(_ data: Data) throws {
        writeLock.lock()
        defer { writeLock.unlock() }
        let sealed = try writerKeys.seal(kind: deviceTLSContentData,
                                         data: data)
        if !sealed.isEmpty {
            try socket.writeAll(sealed)
        }
    }

    /// Closes the underlying socket; a blocked `read()` wakes with an
    /// error.
    public func close() {
        socket.close()
    }

    private static func readRecord(
        _ socket: DeviceSocket) throws -> (kind: UInt8, body: Data) {
        let head = try socket.readExact(5)
        let headBytes = [UInt8](head)
        let length = Int(headBytes[3]) << 8 | Int(headBytes[4])
        let body = try socket.readExact(length)
        return (headBytes[0], body)
    }

    /// Runs the handshake on `socket` (timeouts are the caller's to
    /// set). Throws DeviceTLSError / DeviceTCPError.
    public static func connect(socket: DeviceSocket,
                               psk: Data) throws -> DeviceTLSConnection {
        let clientRandom = CryptoMore.randomData(count: 32)
        var helloBody = Data(deviceTLSVersion)
        helloBody.append(clientRandom)
        helloBody.append(0)  // empty session id
        helloBody.append(contentsOf: [0x00, 0x04, 0x00, 0xAF, 0x00, 0x8C])
        helloBody.append(contentsOf: [0x01, 0x00])  // null compression
        let hello = deviceTLSHandshakeMsg(kind: 1, body: helloBody)
        var transcript = hello
        try socket.writeAll(
            deviceTLSRecord(kind: deviceTLSContentHandshake, body: hello))

        var serverRandom: Data?
        var suiteID: UInt16?
        var pending = Data()
        var done = false
        while !done {
            let (kind, body) = try readRecord(socket)
            if kind == deviceTLSContentAlert {
                throw DeviceTLSError(deviceTLSAlertText(body))
            }
            if kind != deviceTLSContentHandshake {
                throw DeviceTLSError(
                    "unexpected TLS record \(kind) during handshake")
            }
            transcript.append(body)
            pending.append(body)
            while pending.count >= 4 {
                let head = [UInt8](pending.prefix(4))
                let n = Int(head[1]) << 16 | Int(head[2]) << 8 | Int(head[3])
                if pending.count < 4 + n { break }
                let msg = pending.subdata(in: 0..<(4 + n))
                pending = pending.subdata(in: (4 + n)..<pending.count)
                let msgBytes = [UInt8](msg)
                if msgBytes[0] == 2 {  // ServerHello
                    if msg.count < 39 {
                        throw DeviceTLSError("short ServerHello")
                    }
                    serverRandom = msg.subdata(in: 6..<38)
                    let at = 39 + Int(msgBytes[38])
                    if msg.count < at + 2 {
                        throw DeviceTLSError("short ServerHello")
                    }
                    suiteID = UInt16(msgBytes[at]) << 8
                        | UInt16(msgBytes[at + 1])
                    if let chosen = suiteID,
                       deviceTLSSuites[chosen] == nil {
                        throw DeviceTLSError(
                            "server chose suite 0x"
                            + String(format: "%04X", Int(chosen)))
                    }
                } else if msgBytes[0] == 14 {  // ServerHelloDone
                    done = true
                }
            }
        }
        guard let serverRandomValue = serverRandom,
              let chosenSuiteID = suiteID,
              let suite = deviceTLSSuites[chosenSuiteID] else {
            throw DeviceTLSError("no ServerHello")
        }

        func prf(secret: Data, label: String, seed: Data,
                 count: Int) -> Data {
            deviceTLSPHash(suite.prfHash, secret: secret,
                           seed: Data(label.utf8) + seed, count: count)
        }
        let master = prf(secret: deviceTLSPSKPremaster(psk),
                         label: "master secret",
                         seed: clientRandom + serverRandomValue, count: 48)
        let macLength = suite.macHash.digestSize
        let block = prf(secret: master, label: "key expansion",
                        seed: serverRandomValue + clientRandom,
                        count: 2 * macLength + 2 * suite.keyLength)
        let clientKeys = DeviceTLSKeys(
            suite: suite,
            macKey: block.subdata(in: 0..<macLength),
            key: block.subdata(
                in: (2 * macLength)..<(2 * macLength + suite.keyLength)))
        let serverKeys = DeviceTLSKeys(
            suite: suite,
            macKey: block.subdata(in: macLength..<(2 * macLength)),
            key: block.subdata(
                in: (2 * macLength + suite.keyLength)..<(2 * macLength + 2 * suite.keyLength)))

        // Empty PSK identity.
        let keyExchange = deviceTLSHandshakeMsg(kind: 16,
                                                body: Data([0, 0]))
        transcript.append(keyExchange)
        var out = deviceTLSRecord(kind: deviceTLSContentHandshake,
                                  body: keyExchange)
        out.append(deviceTLSRecord(kind: deviceTLSContentCCS,
                                   body: Data([1])))
        let finished = deviceTLSHandshakeMsg(
            kind: 20,
            body: prf(secret: master, label: "client finished",
                      seed: suite.prfHash.digest(transcript), count: 12))
        out.append(try clientKeys.seal(kind: deviceTLSContentHandshake,
                                       data: finished))
        transcript.append(finished)
        try socket.writeAll(out)

        while true {
            let (kind, body) = try readRecord(socket)
            if kind == deviceTLSContentAlert {
                throw DeviceTLSError(deviceTLSAlertText(body))
            }
            if kind == deviceTLSContentCCS { continue }
            if kind != deviceTLSContentHandshake {
                throw DeviceTLSError(
                    "unexpected TLS record \(kind) before Finished")
            }
            let plain = try serverKeys.open(kind: kind, body: body)
            if plain.first != 0x14 { continue }
            let expected = prf(secret: master, label: "server finished",
                               seed: suite.prfHash.digest(transcript),
                               count: 12)
            if plain.count < 16
                || !deviceTLSConstantTimeEqual(
                    plain.subdata(in: 4..<16), expected) {
                throw DeviceTLSError(
                    "server Finished does not verify (wrong key?)")
            }
            break
        }
        NovaLog.log("device: TLS-PSK suite 0x"
                    + String(format: "%04X", Int(chosenSuiteID)) + " up")
        return DeviceTLSConnection(socket: socket,
                                   readerKeys: serverKeys,
                                   writerKeys: clientKeys)
    }
}
