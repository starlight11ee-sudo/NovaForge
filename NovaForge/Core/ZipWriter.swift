import Compression
import Foundation

/// The signed IPA's zip writer: unchanged entries copied over compressed as
/// they were (recompressing them would be slow and could change bytes the
/// signature seals), new ones deflated as they are written, Unix modes and
/// symlinks kept, ZIP64 when the archive needs it.
/// Port of: the original sign/zipwriter.py
///
/// Difference from the original: a new entry is deflated in memory in one
/// shot (Apple Compression's buffer API) instead of streamed at deflate
/// level 1, so a signed binary is held whole plus its compressed form
/// while it is added. Unchanged entries are still copied raw.

public struct ZipWriterError: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) {
        self.message = message
    }
    public var description: String { message }
}

/// The central-directory facts of an entry of the original archive, for
/// copying it over without inflating it (`ZipWriter.copyRaw`).
public struct ZipRawEntry {
    public var name: String
    public var flags: UInt16
    public var method: UInt16
    public var dosTime: UInt16
    public var dosDate: UInt16
    public var crc: UInt32
    public var compressedSize: Int
    public var uncompressedSize: Int
    public var externalAttributes: UInt32
    public var versionNeeded: UInt16

    public init(name: String, flags: UInt16, method: UInt16,
                dosTime: UInt16, dosDate: UInt16, crc: UInt32,
                compressedSize: Int, uncompressedSize: Int,
                externalAttributes: UInt32, versionNeeded: UInt16) {
        self.name = name
        self.flags = flags
        self.method = method
        self.dosTime = dosTime
        self.dosDate = dosDate
        self.crc = crc
        self.compressedSize = compressedSize
        self.uncompressedSize = uncompressedSize
        self.externalAttributes = externalAttributes
        self.versionNeeded = versionNeeded
    }
}

public final class ZipWriter {
    private struct Record {
        var name: Data
        var flags: UInt16
        var method: UInt16
        var dosTime: UInt16
        var dosDate: UInt16
        var crc: UInt32
        var compressedSize: Int
        var uncompressedSize: Int
        var offset: Int
        var externalAttributes: UInt32
        var version: UInt16
    }

    private static let localSignature: UInt32 = 0x0403_4b50
    private static let centralSignature: UInt32 = 0x0201_4b50
    private static let endSignature: UInt32 = 0x0605_4b50
    private static let end64Signature: UInt32 = 0x0606_4b50
    private static let locator64Signature: UInt32 = 0x0706_4b50
    private static let max32: Int = 0xffff_ffff

    private let handle: FileHandle
    private var records: [Record] = []
    private var position: Int = 0
    private var finished: Bool = false

    /// Creates (or truncates) the archive at `url`.
    public init(url: URL) throws {
        let directory: URL = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
        guard FileManager.default.createFile(atPath: url.path, contents: nil)
        else {
            throw ZipWriterError("could not create \(url.lastPathComponent)")
        }
        do {
            handle = try FileHandle(forWritingTo: url)
        } catch {
            throw ZipWriterError(
                "could not open \(url.lastPathComponent) for writing: \(error)")
        }
    }

    // MARK: - CRC32 (the ZIP polynomial, as zlib.crc32)

    private static let crcTable: [UInt32] = {
        var table: [UInt32] = []
        table.reserveCapacity(256)
        var n: UInt32 = 0
        while n < 256 {
            var c: UInt32 = n
            var k: Int = 0
            while k < 8 {
                c = (c & 1) != 0 ? (0xedb8_8320 ^ (c >> 1)) : (c >> 1)
                k += 1
            }
            table.append(c)
            n += 1
        }
        return table
    }()

    /// CRC32 of `data`, chained from `seed` the way zlib.crc32 chains.
    public static func crc32(_ data: Data, seed: UInt32 = 0) -> UInt32 {
        var crc: UInt32 = seed ^ 0xffff_ffff
        let table: [UInt32] = crcTable
        for byte in data {
            crc = table[Int((crc ^ UInt32(byte)) & 0xff)] ^ (crc >> 8)
        }
        return crc ^ 0xffff_ffff
    }

    // MARK: - Writing entries

    /// A new entry, deflated. `mode` is the Unix permission bits
    /// (for example 0o755 for an executable, 0o644 otherwise).
    public func add(name: String, data: Data, mode: UInt32) throws {
        if data.count >= Self.max32 {
            throw ZipWriterError("\(name) is too big for one zip entry")
        }
        let compressed: Data
        let method: UInt16
        if data.isEmpty {
            // The raw deflate stream of nothing.
            compressed = Data([0x03, 0x00])
            method = 8
        } else if let deflated: Data = Self.deflate(data) {
            compressed = deflated
            method = 8
        } else {
            // Compression refused (should not happen): stored is still a
            // valid entry, and better than failing the whole signing.
            NovaLog.log("zip: storing \(name) uncompressed (deflate failed)")
            compressed = data
            method = 0
        }
        if compressed.count >= Self.max32 {
            throw ZipWriterError("\(name) is too big for one zip entry")
        }
        let stamp: (time: UInt16, date: UInt16) = Self.dosStamp(Date())
        var record: Record = Record(
            name: Self.nameBytes(name), flags: Self.nameFlags(name),
            method: method, dosTime: stamp.time, dosDate: stamp.date,
            crc: Self.crc32(data), compressedSize: compressed.count,
            uncompressedSize: data.count, offset: 0,
            externalAttributes: (0o100000 | (mode & 0o7777)) << 16,
            version: 20)
        try writeLocal(&record, extra: Data())
        try write(compressed)
        records.append(record)
    }

    /// A symlink entry pointing at `target`.
    public func symlink(name: String, target: String) throws {
        let data: Data = Data(target.utf8)
        let stamp: (time: UInt16, date: UInt16) = Self.dosStamp(Date())
        var record: Record = Record(
            name: Self.nameBytes(name), flags: Self.nameFlags(name),
            method: 0, dosTime: stamp.time, dosDate: stamp.date,
            crc: Self.crc32(data), compressedSize: data.count,
            uncompressedSize: data.count, offset: 0,
            externalAttributes: 0o120777 << 16, version: 20)
        try writeLocal(&record, extra: Data())
        try write(data)
        records.append(record)
    }

    /// Copies an entry of the original archive over as it was:
    /// `compressedData` is its still-compressed bytes from that archive.
    public func copyRaw(entry: ZipRawEntry, compressedData: Data) throws {
        if entry.flags & 1 != 0 {
            throw ZipWriterError("\(entry.name) is encrypted")
        }
        if compressedData.count != entry.compressedSize {
            throw ZipWriterError("\(entry.name) ends early in the archive")
        }
        let big: Bool = entry.compressedSize >= Self.max32
            || entry.uncompressedSize >= Self.max32
        var record: Record = Record(
            name: Self.nameBytes(entry.name),
            flags: Self.nameFlags(entry.name) | (entry.flags & 0x6),
            method: entry.method, dosTime: entry.dosTime,
            dosDate: entry.dosDate, crc: entry.crc,
            compressedSize: entry.compressedSize,
            uncompressedSize: entry.uncompressedSize, offset: 0,
            externalAttributes: entry.externalAttributes,
            version: big ? 45 : 20)
        var extra: Data = Data()
        if big {
            extra.append(Self.u16(1))
            extra.append(Self.u16(16))
            extra.append(Self.u64(UInt64(entry.uncompressedSize)))
            extra.append(Self.u64(UInt64(entry.compressedSize)))
        }
        try writeLocal(&record, extra: extra)
        try write(compressedData)
        records.append(record)
    }

    /// Writes the central directory and closes the archive;
    /// returns the archive's size in bytes.
    public func finish() throws -> Int {
        let start: Int = position
        for record in records {
            var fields: [Int] = []
            var uncompressed: Int = record.uncompressedSize
            var compressed: Int = record.compressedSize
            var offset: Int = record.offset
            if uncompressed >= Self.max32 {
                fields.append(uncompressed)
                uncompressed = Self.max32
            }
            if compressed >= Self.max32 {
                fields.append(compressed)
                compressed = Self.max32
            }
            if offset >= Self.max32 {
                fields.append(offset)
                offset = Self.max32
            }
            var extra: Data = Data()
            if !fields.isEmpty {
                extra.append(Self.u16(1))
                extra.append(Self.u16(UInt16(8 * fields.count)))
                for field in fields {
                    extra.append(Self.u64(UInt64(field)))
                }
            }
            let version: UInt16 = fields.isEmpty ? record.version : 45
            var head: Data = Data()
            head.append(Self.u32(Self.centralSignature))
            head.append(Self.u16(0x0300 | version))
            head.append(Self.u16(version))
            head.append(Self.u16(record.flags))
            head.append(Self.u16(record.method))
            head.append(Self.u16(record.dosTime))
            head.append(Self.u16(record.dosDate))
            head.append(Self.u32(record.crc))
            head.append(Self.u32(UInt32(compressed)))
            head.append(Self.u32(UInt32(uncompressed)))
            head.append(Self.u16(UInt16(record.name.count)))
            head.append(Self.u16(UInt16(extra.count)))
            head.append(Self.u16(0))  // comment length
            head.append(Self.u16(0))  // disk number
            head.append(Self.u16(0))  // internal attributes
            head.append(Self.u32(record.externalAttributes))
            head.append(Self.u32(UInt32(offset)))
            try write(head)
            try write(record.name)
            try write(extra)
        }
        let end: Int = position
        let count: Int = records.count
        let size: Int = end - start
        if count >= 0xffff || size >= Self.max32 || start >= Self.max32 {
            var end64: Data = Data()
            end64.append(Self.u32(Self.end64Signature))
            end64.append(Self.u64(44))
            end64.append(Self.u16(0x032d))
            end64.append(Self.u16(45))
            end64.append(Self.u32(0))
            end64.append(Self.u32(0))
            end64.append(Self.u64(UInt64(count)))
            end64.append(Self.u64(UInt64(count)))
            end64.append(Self.u64(UInt64(size)))
            end64.append(Self.u64(UInt64(start)))
            try write(end64)
            var locator: Data = Data()
            locator.append(Self.u32(Self.locator64Signature))
            locator.append(Self.u32(0))
            locator.append(Self.u64(UInt64(end)))
            locator.append(Self.u32(1))
            try write(locator)
            try write(Self.endRecord(count: 0xffff, size: Self.max32,
                                     start: Self.max32))
        } else {
            try write(Self.endRecord(count: count, size: size, start: start))
        }
        let total: Int = position
        finished = true
        try handle.close()
        return total
    }

    /// Closes the archive without a central directory (the partial file
    /// is the caller's to remove).
    public func abort() {
        if !finished {
            finished = true
            try? handle.close()
        }
    }

    // MARK: - Internals

    private static func endRecord(count: Int, size: Int, start: Int) -> Data {
        var out: Data = Data()
        out.append(u32(endSignature))
        out.append(u16(0))
        out.append(u16(0))
        out.append(u16(UInt16(count)))
        out.append(u16(UInt16(count)))
        out.append(u32(UInt32(size)))
        out.append(u32(UInt32(start)))
        out.append(u16(0))
        return out
    }

    private func writeLocal(_ record: inout Record, extra: Data) throws {
        if record.name.count > 0xffff || extra.count > 0xffff {
            throw ZipWriterError("zip entry name is too long")
        }
        record.offset = position
        var head: Data = Data()
        head.append(Self.u32(Self.localSignature))
        head.append(Self.u16(record.version))
        head.append(Self.u16(record.flags))
        head.append(Self.u16(record.method))
        head.append(Self.u16(record.dosTime))
        head.append(Self.u16(record.dosDate))
        head.append(Self.u32(record.crc))
        head.append(Self.u32(UInt32(min(record.compressedSize, Self.max32))))
        head.append(Self.u32(UInt32(min(record.uncompressedSize, Self.max32))))
        head.append(Self.u16(UInt16(record.name.count)))
        head.append(Self.u16(UInt16(extra.count)))
        try write(head)
        try write(record.name)
        try write(extra)
    }

    private func write(_ data: Data) throws {
        if data.isEmpty { return }
        do {
            try handle.write(contentsOf: data)
        } catch {
            throw ZipWriterError("writing the IPA failed: \(error)")
        }
        position += data.count
    }

    private static func nameBytes(_ name: String) -> Data {
        Data(name.utf8)
    }

    private static func nameFlags(_ name: String) -> UInt16 {
        // Bit 11: the name is UTF-8.
        name.unicodeScalars.contains(where: { $0.value > 127 }) ? 0x800 : 0
    }

    private static func dosStamp(_ date: Date) -> (time: UInt16, date: UInt16) {
        let parts: DateComponents = Calendar.current.dateComponents(
            [.year, .month, .day, .hour, .minute, .second], from: date)
        let year: Int = min(max(parts.year ?? 1980, 1980), 2107)
        let month: Int = parts.month ?? 1
        let day: Int = parts.day ?? 1
        let hour: Int = parts.hour ?? 0
        let minute: Int = parts.minute ?? 0
        let second: Int = parts.second ?? 0
        let time: UInt16 = UInt16((hour << 11) | (minute << 5) | (second / 2))
        let dayStamp: UInt16 = UInt16(
            ((year - 1980) << 9) | (month << 5) | day)
        return (time, dayStamp)
    }

    /// Raw DEFLATE (ZIP method 8). Apple Compression's COMPRESSION_ZLIB
    /// is a raw deflate stream (no zlib header), which is exactly the
    /// format ZIP entries use; the same fact ZipReader's inflate relies on.
    private static func deflate(_ data: Data) -> Data? {
        var capacity: Int = max(64, data.count + data.count / 8 + 1024)
        var attempt: Int = 0
        while attempt < 3 {
            var destination: [UInt8] = [UInt8](repeating: 0, count: capacity)
            let sourceCount: Int = data.count
            let written: Int = data.withUnsafeBytes {
                (source: UnsafeRawBufferPointer) -> Int in
                guard let sourceBase: UnsafeRawPointer = source.baseAddress
                else { return 0 }
                return destination.withUnsafeMutableBufferPointer {
                    (buffer: inout UnsafeMutableBufferPointer<UInt8>) -> Int in
                    guard let destinationBase:
                            UnsafeMutablePointer<UInt8> = buffer.baseAddress
                    else { return 0 }
                    return compression_encode_buffer(
                        destinationBase, buffer.count,
                        sourceBase.assumingMemoryBound(to: UInt8.self),
                        sourceCount, nil, COMPRESSION_ZLIB)
                }
            }
            if written > 0 {
                return Data(destination.prefix(written))
            }
            capacity *= 2
            attempt += 1
        }
        return nil
    }

    private static func u16(_ value: UInt16) -> Data {
        Data([UInt8(value & 0xff), UInt8((value >> 8) & 0xff)])
    }

    private static func u32(_ value: UInt32) -> Data {
        Data([UInt8(value & 0xff), UInt8((value >> 8) & 0xff),
              UInt8((value >> 16) & 0xff), UInt8((value >> 24) & 0xff)])
    }

    private static func u64(_ value: UInt64) -> Data {
        var bytes: [UInt8] = []
        var rest: UInt64 = value
        var i: Int = 0
        while i < 8 {
            bytes.append(UInt8(rest & 0xff))
            rest >>= 8
            i += 1
        }
        return Data(bytes)
    }
}
