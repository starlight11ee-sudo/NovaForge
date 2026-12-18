import Compression
import Foundation

/// Minimal ZIP central-directory reader for inspecting an IPA
/// without extracting it. Stored (0) and deflate (8) entries are
/// supported; ZIP64 is not (it throws a clear error).
/// In the original this area was sign/bundle.py + sign/zipwriter.py;
/// this reader is only for peeking, not for signing.
public struct ZipEntry: Identifiable {
    public var id: String { name }
    public let name: String
    public let method: UInt16
    public let compressedSize: Int
    public let uncompressedSize: Int
    public let localHeaderOffset: Int
}

public enum ZipError: Error, CustomStringConvertible {
    case notAZip
    case zip64Unsupported
    case truncated
    case unsupportedMethod(UInt16)
    case inflateFailed
    case entryNotFound(String)
    public var description: String {
        switch self {
        case .notAZip: return "not a ZIP/IPA file (no end-of-central-directory record)"
        case .zip64Unsupported: return "ZIP64 archives are not supported yet"
        case .truncated: return "ZIP file is truncated"
        case .unsupportedMethod(let m): return "unsupported ZIP compression method \(m)"
        case .inflateFailed: return "could not decompress deflate entry"
        case .entryNotFound(let name): return "entry not found: \(name)"
        }
    }
}

public struct ZipReader {
    public let entries: [ZipEntry]
    private let data: Data

    public init(data: Data) throws {
        self.data = data
        self.entries = try Self.parseCentralDirectory(data)
    }

    public init(url: URL) throws {
        try self.init(data: Data(contentsOf: url))
    }

    private static func u16(_ bytes: [UInt8], _ offset: Int) -> Int {
        Int(bytes[offset]) | Int(bytes[offset + 1]) << 8
    }

    private static func u32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset]) | UInt32(bytes[offset + 1]) << 8
            | UInt32(bytes[offset + 2]) << 16 | UInt32(bytes[offset + 3]) << 24
    }

    private static func parseCentralDirectory(_ data: Data) throws -> [ZipEntry] {
        let bytes = [UInt8](data)
        guard bytes.count >= 22 else { throw ZipError.notAZip }
        // Find the end-of-central-directory record from the end (comment <= 64KB).
        var eocd = -1
        let searchStart = max(0, bytes.count - 22 - 65_535)
        var i = bytes.count - 22
        while i >= searchStart {
            if u32(bytes, i) == 0x0605_4b50 {
                eocd = i
                break
            }
            i -= 1
        }
        guard eocd >= 0 else { throw ZipError.notAZip }
        let totalEntries = u16(bytes, eocd + 10)
        let cdOffset = Int(u32(bytes, eocd + 16))
        if totalEntries == 0xffff || cdOffset == 0xffff_ffff {
            throw ZipError.zip64Unsupported
        }

        var entries: [ZipEntry] = []
        var pos = cdOffset
        for _ in 0..<totalEntries {
            guard pos + 46 <= bytes.count, u32(bytes, pos) == 0x0201_4b50 else {
                throw ZipError.truncated
            }
            let method = UInt16(u16(bytes, pos + 10))
            let compressed = u32(bytes, pos + 20)
            let uncompressed = u32(bytes, pos + 24)
            let nameLength = u16(bytes, pos + 28)
            let extraLength = u16(bytes, pos + 30)
            let commentLength = u16(bytes, pos + 32)
            let localOffset = u32(bytes, pos + 42)
            if compressed == 0xffff_ffff || uncompressed == 0xffff_ffff
                || localOffset == 0xffff_ffff {
                throw ZipError.zip64Unsupported
            }
            let nameStart = pos + 46
            guard nameStart + nameLength <= bytes.count else { throw ZipError.truncated }
            let name = String(decoding: bytes[nameStart..<(nameStart + nameLength)],
                              as: UTF8.self)
            entries.append(ZipEntry(name: name, method: method,
                                    compressedSize: Int(compressed),
                                    uncompressedSize: Int(uncompressed),
                                    localHeaderOffset: Int(localOffset)))
            pos = nameStart + nameLength + extraLength + commentLength
        }
        return entries
    }

    public func entry(named name: String) -> ZipEntry? {
        entries.first { $0.name == name }
    }

    /// The (decompressed) data of one entry.
    public func data(for entry: ZipEntry) throws -> Data {
        let bytes = [UInt8](data)
        let pos = entry.localHeaderOffset
        guard pos + 30 <= bytes.count, Self.u32(bytes, pos) == 0x0403_4b50 else {
            throw ZipError.truncated
        }
        let nameLength = Self.u16(bytes, pos + 26)
        let extraLength = Self.u16(bytes, pos + 28)
        let start = pos + 30 + nameLength + extraLength
        let end = start + entry.compressedSize
        guard end <= bytes.count else { throw ZipError.truncated }
        let compressed = Data(bytes[start..<end])

        switch entry.method {
        case 0:
            return compressed
        case 8:
            return try Self.inflate(compressed, expectedSize: entry.uncompressedSize)
        default:
            throw ZipError.unsupportedMethod(entry.method)
        }
    }

    public func data(named name: String) throws -> Data {
        guard let entry = entry(named: name) else { throw ZipError.entryNotFound(name) }
        return try data(for: entry)
    }

    /// Raw DEFLATE (ZIP method 8). Apple Compression's COMPRESSION_ZLIB
    /// takes a raw deflate stream (no zlib header), which is exactly the
    /// format ZIP entries use.
    private static func inflate(_ compressed: Data, expectedSize: Int) throws -> Data {
        if expectedSize == 0 { return Data() }
        var destination = [UInt8](repeating: 0, count: expectedSize)
        let written = compressed.withUnsafeBytes { source -> Int in
            guard let base = source.baseAddress else { return 0 }
            return compression_decode_buffer(
                &destination, destination.count,
                base.assumingMemoryBound(to: UInt8.self), compressed.count,
                nil, COMPRESSION_ZLIB)
        }
        guard written == expectedSize else { throw ZipError.inflateFailed }
        return Data(destination)
    }
}
