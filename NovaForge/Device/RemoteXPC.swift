import Foundation

/// RemoteXPC: XPC objects inside a minimal HTTP/2 client (no HPACK:
/// every HEADERS frame is empty). Used for RemoteServiceDiscovery,
/// which hands out the port of every service inside the tunnel, and
/// for CoreDevice's services.
///
/// Handshake as the original performs it with iOS 17-27: SETTINGS
/// (max streams 100, window 1 MiB), WINDOW_UPDATE 983041, open stream
/// 1, root message {} (flags 0x1), open stream 3, reply init
/// (0x400001), root 0x201, then the "Handshake" dictionary with one
/// fixed host UUID (iOS 27.2+ tears down a tunnel's services when a
/// second connection presents a different one). Message id is always 1.
///
/// Large payloads go as XPC file transfers: the message names them
/// (type 0x1A000, transfer id + size), then each is pushed on its own
/// stream (5, 7, ...) after a preamble (flags 0x100001), honouring the
/// peer's HTTP/2 flow-control windows.
///
/// Values are `RemoteXPCValue`. Note this encoding is XPC's own binary
/// object format, NOT OPACK — OPACK is the pairing (pair-setup)
/// encoding; the original xpc.py does not use it, and neither does
/// this port. A non-negative integer is sent as uint64 (what
/// CoreDevice expects); `.int64` forces int64. Dictionaries keep
/// insertion order (ordered pairs), as the Python dicts did.
///
/// Port of: device/xpc.py
/// NOTE: not compiled/tested yet; ported line by line from the Python.
public struct RemoteXPCError: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

public indirect enum RemoteXPCValue {
    case null
    case bool(Bool)
    case int64(Int64)
    case uint64(UInt64)
    case double(Double)
    /// XPC date: raw UInt64 as it arrives on the wire.
    case date(UInt64)
    case data(Data)
    case string(String)
    case uuid(UUID)
    case fileTransfer(id: UInt64, size: UInt64)
    case array([RemoteXPCValue])
    case dictionary([(String, RemoteXPCValue)])

    /// Dictionary lookup by key (nil for non-dictionaries / missing).
    public subscript(key: String) -> RemoteXPCValue? {
        guard case .dictionary(let pairs) = self else { return nil }
        for (name, value) in pairs where name == key {
            return value
        }
        return nil
    }

    public var dictionaryPairs: [(String, RemoteXPCValue)]? {
        guard case .dictionary(let pairs) = self else { return nil }
        return pairs
    }

    public var stringValue: String? {
        guard case .string(let value) = self else { return nil }
        return value
    }

    public var boolValue: Bool? {
        guard case .bool(let value) = self else { return nil }
        return value
    }

    /// Integer view of int64/uint64/date values (nil when absent or
    /// out of Int64 range).
    public var int64Value: Int64? {
        switch self {
        case .int64(let value):
            return value
        case .uint64(let value), .date(let value):
            return value <= UInt64(Int64.max) ? Int64(value) : nil
        default:
            return nil
        }
    }

    public var isEmptyDictionary: Bool {
        guard case .dictionary(let pairs) = self else { return false }
        return pairs.isEmpty
    }

    /// A plist-like value (UUIDs as text, nulls as ""), as the
    /// original's `to_plain`.
    public func toPlain() -> Any {
        switch self {
        case .null:
            return ""
        case .bool(let value):
            return value
        case .int64(let value):
            return value
        case .uint64(let value), .date(let value):
            if value <= UInt64(Int64.max) { return Int64(value) }
            return value
        case .double(let value):
            return value
        case .data(let value):
            return value
        case .string(let value):
            return value
        case .uuid(let value):
            return value.uuidString
        case .fileTransfer(_, let size):
            if size <= UInt64(Int64.max) { return Int64(size) }
            return size
        case .array(let values):
            return values.map { $0.toPlain() }
        case .dictionary(let pairs):
            var out: [String: Any] = [:]
            for (name, value) in pairs {
                out[name] = value.toPlain()
            }
            return out
        }
    }
}

// MARK: - XPC object encoding

private let remoteXPCWrapperMagic: UInt32 = 0x29B0_0B92
private let remoteXPCPayloadMagic: UInt32 = 0x4213_3742

private func remoteXPCPad(_ out: inout [UInt8]) {
    while out.count % 4 != 0 { out.append(0) }
}

private func remoteXPCAppendLE32(_ out: inout [UInt8], _ value: UInt32) {
    out.append(UInt8(value & 0xFF))
    out.append(UInt8((value >> 8) & 0xFF))
    out.append(UInt8((value >> 16) & 0xFF))
    out.append(UInt8((value >> 24) & 0xFF))
}

private func remoteXPCAppendLE64(_ out: inout [UInt8], _ value: UInt64) {
    for i in 0..<8 {
        out.append(UInt8((value >> UInt64(8 * i)) & 0xFF))
    }
}

private func remoteXPCEncode(_ value: RemoteXPCValue,
                             into out: inout [UInt8]) {
    switch value {
    case .null:
        remoteXPCAppendLE32(&out, 0x1000)
    case .bool(let flag):
        remoteXPCAppendLE32(&out, 0x2000)
        out.append(contentsOf: [flag ? 1 : 0, 0, 0, 0])
    case .int64(let number):
        remoteXPCAppendLE32(&out, 0x3000)
        remoteXPCAppendLE64(&out, UInt64(bitPattern: number))
    case .uint64(let number):
        remoteXPCAppendLE32(&out, 0x4000)
        remoteXPCAppendLE64(&out, number)
    case .double(let number):
        remoteXPCAppendLE32(&out, 0x5000)
        remoteXPCAppendLE64(&out, number.bitPattern)
    case .date(let number):
        remoteXPCAppendLE32(&out, 0x7000)
        remoteXPCAppendLE64(&out, number)
    case .data(let data):
        remoteXPCAppendLE32(&out, 0x8000)
        remoteXPCAppendLE32(&out, UInt32(data.count))
        out.append(contentsOf: [UInt8](data))
        remoteXPCPad(&out)
    case .string(let string):
        let raw = [UInt8](string.utf8)
        remoteXPCAppendLE32(&out, 0x9000)
        remoteXPCAppendLE32(&out, UInt32(raw.count + 1))
        out.append(contentsOf: raw)
        out.append(0)
        remoteXPCPad(&out)
    case .uuid(let uuid):
        remoteXPCAppendLE32(&out, 0xA000)
        var tuple = uuid.uuid
        let bytes = withUnsafeBytes(of: &tuple) { Data($0) }
        out.append(contentsOf: [UInt8](bytes))
    case .fileTransfer(let id, let size):
        remoteXPCAppendLE32(&out, 0x1A000)
        remoteXPCAppendLE64(&out, id)
        remoteXPCEncode(.dictionary([("s", .uint64(size))]), into: &out)
    case .array(let values):
        remoteXPCAppendLE32(&out, 0xE000)
        var body: [UInt8] = []
        remoteXPCAppendLE32(&body, UInt32(values.count))
        for item in values {
            remoteXPCEncode(item, into: &body)
        }
        remoteXPCAppendLE32(&out, UInt32(body.count))
        out.append(contentsOf: body)
    case .dictionary(let pairs):
        remoteXPCAppendLE32(&out, 0xF000)
        var body: [UInt8] = []
        remoteXPCAppendLE32(&body, UInt32(pairs.count))
        for (name, item) in pairs {
            body.append(contentsOf: [UInt8](name.utf8))
            body.append(0)
            remoteXPCPad(&body)
            remoteXPCEncode(item, into: &body)
        }
        remoteXPCAppendLE32(&out, UInt32(body.count))
        out.append(contentsOf: body)
    }
}

private func remoteXPCEncodePayload(_ value: RemoteXPCValue) -> Data {
    var out: [UInt8] = []
    remoteXPCAppendLE32(&out, remoteXPCPayloadMagic)
    remoteXPCAppendLE32(&out, 5)
    remoteXPCEncode(value, into: &out)
    return Data(out)
}

private final class RemoteXPCReader {
    private let data: [UInt8]
    private var at: Int

    init(data: [UInt8], at: Int) {
        self.data = data
        self.at = at
    }

    func take(_ count: Int) throws -> [UInt8] {
        if count < 0 || at + count > data.count {
            throw RemoteXPCError("truncated XPC object")
        }
        let slice = Array(data[at..<(at + count)])
        at += count
        return slice
    }

    func u32() throws -> UInt32 {
        let b = try take(4)
        return UInt32(b[0]) | UInt32(b[1]) << 8
            | UInt32(b[2]) << 16 | UInt32(b[3]) << 24
    }

    func u64() throws -> UInt64 {
        let b = try take(8)
        var value: UInt64 = 0
        for i in 0..<8 {
            value |= UInt64(b[i]) << UInt64(8 * i)
        }
        return value
    }

    func pad() {
        at = (at + 3) & ~3
    }

    func value(depth: Int = 0) throws -> RemoteXPCValue {
        if depth > 32 {
            throw RemoteXPCError("XPC nested too deeply")
        }
        let kind = try u32()
        switch kind {
        case 0x1000:
            return .null
        case 0x2000:
            return .bool(try take(4)[0] != 0)
        case 0x3000:
            return .int64(Int64(bitPattern: try u64()))
        case 0x4000:
            return .uint64(try u64())
        case 0x5000:
            return .double(Double(bitPattern: try u64()))
        case 0x7000:
            return .date(try u64())
        case 0x8000, 0x9000:
            let raw = try take(Int(try u32()))
            pad()
            if kind == 0x8000 {
                return .data(Data(raw))
            }
            let end = raw.firstIndex(of: 0) ?? raw.count
            return .string(String(decoding: raw[0..<end], as: UTF8.self))
        case 0xA000:
            let b = try take(16)
            return .uuid(UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5],
                                     b[6], b[7], b[8], b[9], b[10], b[11],
                                     b[12], b[13], b[14], b[15])))
        case 0x1A000:
            let id = try u64()
            let detail = try value(depth: depth + 1)
            var size: UInt64 = 0
            if let sizeValue = detail["s"]?.int64Value, sizeValue >= 0 {
                size = UInt64(sizeValue)
            }
            return .fileTransfer(id: id, size: size)
        case 0xE000:
            _ = try u32()
            let count = Int(try u32())
            var values: [RemoteXPCValue] = []
            for _ in 0..<count {
                values.append(try value(depth: depth + 1))
            }
            return .array(values)
        case 0xF000:
            _ = try u32()
            let count = Int(try u32())
            var pairs: [(String, RemoteXPCValue)] = []
            for _ in 0..<count {
                var end = at
                while end < data.count && data[end] != 0 {
                    end += 1
                }
                if end >= data.count {
                    throw RemoteXPCError("unterminated XPC key")
                }
                let key = String(decoding: data[at..<end], as: UTF8.self)
                at = end + 1
                pad()
                pairs.append((key, try value(depth: depth + 1)))
            }
            return .dictionary(pairs)
        default:
            throw RemoteXPCError(
                "unknown XPC type 0x" + String(format: "%X", Int(kind)))
        }
    }
}

private func remoteXPCDecodePayload(_ data: Data) throws -> RemoteXPCValue {
    let bytes = [UInt8](data)
    if bytes.count < 8 {
        throw RemoteXPCError("bad XPC payload header")
    }
    let magic = UInt32(bytes[0]) | UInt32(bytes[1]) << 8
        | UInt32(bytes[2]) << 16 | UInt32(bytes[3]) << 24
    if magic != remoteXPCPayloadMagic {
        throw RemoteXPCError("bad XPC payload header")
    }
    return try RemoteXPCReader(data: bytes, at: 8).value()
}

private func remoteXPCWrapper(flags: UInt32,
                              body: RemoteXPCValue?,
                              id: UInt64 = 1) -> Data {
    let payload = body.map { remoteXPCEncodePayload($0) } ?? Data()
    var out: [UInt8] = []
    remoteXPCAppendLE32(&out, remoteXPCWrapperMagic)
    remoteXPCAppendLE32(&out, flags)
    remoteXPCAppendLE64(&out, UInt64(payload.count))
    remoteXPCAppendLE64(&out, id)
    out.append(contentsOf: [UInt8](payload))
    return Data(out)
}

/// Byte buffer with a consume offset (the root/reply channels).
private final class RemoteXPCBuffer {
    private var buf: [UInt8] = []
    private var start = 0

    var count: Int { buf.count - start }

    func append(_ data: Data) {
        buf.append(contentsOf: [UInt8](data))
    }

    func u32(at offset: Int) -> UInt32 {
        let i = start + offset
        return UInt32(buf[i]) | UInt32(buf[i + 1]) << 8
            | UInt32(buf[i + 2]) << 16 | UInt32(buf[i + 3]) << 24
    }

    func u64(at offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for i in 0..<8 {
            value |= UInt64(buf[start + offset + i]) << UInt64(8 * i)
        }
        return value
    }

    func take(_ count: Int) -> Data {
        let out = Data(buf[(start + 24)..<(start + 24 + count)])
        start += 24 + count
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

// MARK: - HTTP/2 transport

private let remoteXPCPreface = Data(
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
private let remoteXPCFrameData: UInt8 = 0
private let remoteXPCFrameHeaders: UInt8 = 1
private let remoteXPCFrameRSTStream: UInt8 = 3
private let remoteXPCFrameSettings: UInt8 = 4
private let remoteXPCFramePing: UInt8 = 6
private let remoteXPCFrameGoAway: UInt8 = 7
private let remoteXPCFrameWindowUpdate: UInt8 = 8
private let remoteXPCFlagACK: UInt8 = 1
private let remoteXPCFlagEndHeaders: UInt8 = 4
private let remoteXPCFlagEndStream: UInt8 = 1
private let remoteXPCDefaultWindow = 65535
private let remoteXPCRootStream: UInt32 = 1
private let remoteXPCReplyStream: UInt32 = 3
private let remoteXPCMaxFrame = 16384

/// One RemoteXPC connection over a tunnel TCP connection. Blocking;
/// use off the main thread. Not thread-safe (one reader/writer).
public final class RemoteXPCConnection {
    private let conn: DeviceTCPConnection
    private let root = RemoteXPCBuffer()
    private let reply = RemoteXPCBuffer()
    // What the peer lets us send: on the connection, per stream, and
    // the window a new stream starts with.
    private var connWindow = remoteXPCDefaultWindow
    private var streamWindows: [UInt32: Int] = [:]
    private var initialWindow = remoteXPCDefaultWindow
    private var nextFileStream: UInt32 = 5

    private init(conn: DeviceTCPConnection) {
        self.conn = conn
    }

    public func close() {
        conn.close()
    }

    private func frame(kind: UInt8, flags: UInt8, stream: UInt32,
                       payload: Data = Data()) throws {
        var head: [UInt8] = [UInt8((payload.count >> 16) & 0xFF),
                             UInt8((payload.count >> 8) & 0xFF),
                             UInt8(payload.count & 0xFF), kind, flags,
                             UInt8((stream >> 24) & 0xFF),
                             UInt8((stream >> 16) & 0xFF),
                             UInt8((stream >> 8) & 0xFF),
                             UInt8(stream & 0xFF)]
        head.append(contentsOf: [UInt8](payload))
        try conn.writeAll(Data(head))
    }

    /// DATA frames within the peer's windows (reading frames until it
    /// grants more), the last one with END_STREAM when `end`.
    private func data(stream: UInt32, payload: Data,
                      end: Bool = false) throws {
        if payload.isEmpty {
            try frame(kind: remoteXPCFrameData,
                      flags: end ? remoteXPCFlagEndStream : 0,
                      stream: stream)
            return
        }
        var at = 0
        while at < payload.count {
            let chunkEnd = min(at + remoteXPCMaxFrame, payload.count)
            let chunk = payload.subdata(in: at..<chunkEnd)
            let need = chunk.count
            while connWindow < need
                || (streamWindows[stream] ?? initialWindow) < need {
                try readFrame()
            }
            connWindow -= need
            streamWindows[stream] =
                (streamWindows[stream] ?? initialWindow) - need
            let last = chunkEnd == payload.count
            try frame(kind: remoteXPCFrameData,
                      flags: end && last ? remoteXPCFlagEndStream : 0,
                      stream: stream, payload: chunk)
            at = chunkEnd
        }
    }

    /// Pushes one file transfer the last message announced.
    public func sendFile(transferID: UInt64, data payload: Data) throws {
        let stream = nextFileStream
        nextFileStream += 2
        try frame(kind: remoteXPCFrameHeaders,
                  flags: remoteXPCFlagEndHeaders, stream: stream)
        try data(stream: stream,
                 payload: remoteXPCWrapper(flags: 0x0010_0001, body: nil,
                                           id: transferID))
        try data(stream: stream, payload: payload)
        try data(stream: stream, payload: Data(), end: true)
    }

    public static func connect(
        conn: DeviceTCPConnection) throws -> RemoteXPCConnection {
        let x = RemoteXPCConnection(conn: conn)
        try conn.writeAll(remoteXPCPreface)
        // SETTINGS: max concurrent streams 100, initial window 1 MiB.
        var settings: [UInt8] = []
        for (key, value) in [(UInt16(3), UInt32(100)),
                             (UInt16(4), UInt32(1048576))] {
            settings.append(UInt8(key >> 8))
            settings.append(UInt8(key & 0xFF))
            settings.append(UInt8((value >> 24) & 0xFF))
            settings.append(UInt8((value >> 16) & 0xFF))
            settings.append(UInt8((value >> 8) & 0xFF))
            settings.append(UInt8(value & 0xFF))
        }
        try x.frame(kind: remoteXPCFrameSettings, flags: 0, stream: 0,
                    payload: Data(settings))
        try x.frame(kind: remoteXPCFrameWindowUpdate, flags: 0, stream: 0,
                    payload: Data([0, 0x0F, 0x00, 0x01]))  // 983041
        try x.frame(kind: remoteXPCFrameHeaders,
                    flags: remoteXPCFlagEndHeaders,
                    stream: remoteXPCRootStream)
        try x.data(stream: remoteXPCRootStream,
                   payload: remoteXPCWrapper(flags: 0x1,
                                             body: .dictionary([])))
        try x.frame(kind: remoteXPCFrameHeaders,
                    flags: remoteXPCFlagEndHeaders,
                    stream: remoteXPCReplyStream)
        try x.data(stream: remoteXPCReplyStream,
                   payload: remoteXPCWrapper(flags: 0x0040_0001, body: nil))
        try x.data(stream: remoteXPCRootStream,
                   payload: remoteXPCWrapper(flags: 0x201, body: nil))
        return x
    }

    public func send(_ value: RemoteXPCValue,
                     wantingReply: Bool = false) throws {
        try data(stream: remoteXPCRootStream,
                 payload: remoteXPCWrapper(
                     flags: 0x101 | (wantingReply ? 0x10000 : 0),
                     body: value))
    }

    /// The RSD/CoreDevice handshake dictionary. `hostUUID` is the 16
    /// raw bytes of the one fixed host UUID (see DeviceSession).
    public func sendDeviceHandshake(hostUUID: Data) throws {
        let b = [UInt8](hostUUID)
        guard b.count == 16 else {
            throw RemoteXPCError("host UUID must be 16 bytes")
        }
        let uuid = UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6],
                               b[7], b[8], b[9], b[10], b[11], b[12],
                               b[13], b[14], b[15]))
        try send(.dictionary([
            ("MessageType", .string("Handshake")),
            ("MessagingProtocolVersion", .uint64(7)),
            ("UUID", .uuid(uuid)),
            ("Properties", .dictionary([
                ("RemoteXPCVersionFlags", .uint64(0x0100_0000_0000_0006)),
                ("SensitivePropertiesVisible", .bool(true)),
            ])),
            ("Services", .dictionary([])),
        ]))
    }

    /// The next non-empty message from either channel.
    public func recv() throws -> RemoteXPCValue {
        while true {
            for buf in [root, reply] {
                while buf.count >= 24 {
                    if buf.u32(at: 0) != remoteXPCWrapperMagic {
                        throw RemoteXPCError("bad XPC wrapper magic")
                    }
                    let size = buf.u64(at: 8)
                    if size > UInt64(256 * 1024 * 1024) {
                        throw RemoteXPCError("XPC message too large")
                    }
                    if buf.count < 24 + Int(size) { break }
                    let body = buf.take(Int(size))
                    if size > 0 {
                        let value = try remoteXPCDecodePayload(body)
                        if !value.isEmptyDictionary {
                            return value
                        }
                    }
                }
            }
            try readFrame()
        }
    }

    private func readFrame() throws {
        let header = [UInt8](try conn.readExact(9))
        let length = Int(header[0]) << 16 | Int(header[1]) << 8
            | Int(header[2])
        let kind = header[3]
        let flags = header[4]
        let stream = (UInt32(header[5]) << 24 | UInt32(header[6]) << 16
            | UInt32(header[7]) << 8 | UInt32(header[8])) & 0x7FFF_FFFF
        let payload = length > 0 ? try conn.readExact(length) : Data()
        let payloadBytes = [UInt8](payload)
        if kind == remoteXPCFrameSettings && flags & remoteXPCFlagACK == 0 {
            var at = 0
            while at + 6 <= payloadBytes.count {
                let key = UInt16(payloadBytes[at]) << 8
                    | UInt16(payloadBytes[at + 1])
                let value = Int(UInt32(payloadBytes[at + 2]) << 24
                    | UInt32(payloadBytes[at + 3]) << 16
                    | UInt32(payloadBytes[at + 4]) << 8
                    | UInt32(payloadBytes[at + 5]))
                if key == 4 {
                    let delta = value - initialWindow
                    initialWindow = value
                    for streamID in Array(streamWindows.keys) {
                        streamWindows[streamID] =
                            (streamWindows[streamID] ?? 0) + delta
                    }
                }
                at += 6
            }
            try frame(kind: remoteXPCFrameSettings,
                      flags: remoteXPCFlagACK, stream: 0)
        } else if kind == remoteXPCFrameWindowUpdate
                    && payloadBytes.count == 4 {
            let increment = Int((UInt32(payloadBytes[0]) << 24
                | UInt32(payloadBytes[1]) << 16
                | UInt32(payloadBytes[2]) << 8
                | UInt32(payloadBytes[3])) & 0x7FFF_FFFF)
            if stream == 0 {
                connWindow += increment
            } else {
                streamWindows[stream] =
                    (streamWindows[stream] ?? initialWindow) + increment
            }
        } else if kind == remoteXPCFramePing && flags & remoteXPCFlagACK == 0 {
            try frame(kind: remoteXPCFramePing, flags: remoteXPCFlagACK,
                      stream: 0, payload: payload)
        } else if kind == remoteXPCFrameData {
            if !payload.isEmpty {
                let increment = Data([
                    UInt8((payload.count >> 24) & 0xFF),
                    UInt8((payload.count >> 16) & 0xFF),
                    UInt8((payload.count >> 8) & 0xFF),
                    UInt8(payload.count & 0xFF)])
                try frame(kind: remoteXPCFrameWindowUpdate, flags: 0,
                          stream: 0, payload: increment)
                try frame(kind: remoteXPCFrameWindowUpdate, flags: 0,
                          stream: stream, payload: increment)
            }
            if stream == remoteXPCRootStream {
                root.append(payload)
            } else if stream == remoteXPCReplyStream {
                reply.append(payload)
            }
        } else if kind == remoteXPCFrameRSTStream && stream < 5 {
            // A finished file-transfer stream (5, 7, ...) is reset by
            // the device: normal.
            throw RemoteXPCError("the device reset XPC stream \(stream)")
        } else if kind == remoteXPCFrameGoAway {
            let text = payloadBytes.count > 8
                ? String(decoding: payloadBytes[8...], as: UTF8.self) : ""
            throw RemoteXPCError("the device closed RemoteXPC: \(text)")
        }
    }

    /// RSD: ({service name: port}, device properties).
    public static func rsdHandshake(
        conn: DeviceTCPConnection,
        hostUUID: Data) throws -> (services: [String: UInt16],
                                   properties: [String: RemoteXPCValue]) {
        let x = try connect(conn: conn)
        try x.sendDeviceHandshake(hostUUID: hostUUID)
        let peer = try x.recv()
        guard peer.dictionaryPairs != nil else {
            throw RemoteXPCError("RSD answer is not a dictionary")
        }
        guard let listed = peer["Services"]?.dictionaryPairs else {
            throw RemoteXPCError("RSD answer has no Services")
        }
        var services: [String: UInt16] = [:]
        for (name, entry) in listed {
            // The device sends Port as a string ("59236"), not a
            // number; accept both or every service is dropped and
            // install fails with "does not offer com.apple.afc...".
            let raw = entry["Port"]
            let port = raw?.int64Value
                ?? raw?.stringValue.flatMap { Int64($0) }
            if let port, port > 0 && port < 65536 {
                services[name] = UInt16(port)
            }
        }
        var properties: [String: RemoteXPCValue] = [:]
        if let pairs = peer["Properties"]?.dictionaryPairs {
            for (name, value) in pairs {
                properties[name] = value
            }
        }
        return (services, properties)
    }
}
