import Foundation

/// TLV8 as Apple's pair-setup uses it: one byte type, one byte length,
/// values over 255 bytes are split into fragments of the same type
/// (joined again when decoding).
/// Port of: pairing/tlv8.py
public enum TLV8 {
    public enum Kind {
        public static let method: UInt8 = 0
        public static let identifier: UInt8 = 1
        public static let salt: UInt8 = 2
        public static let publicKey: UInt8 = 3
        public static let proof: UInt8 = 4
        public static let encryptedData: UInt8 = 5
        public static let state: UInt8 = 6
        public static let error: UInt8 = 7
        public static let signature: UInt8 = 10
        public static let info: UInt8 = 17
    }

    public enum TLV8Error: Error, CustomStringConvertible {
        case truncated
        case trailingByte
        public var description: String {
            switch self {
            case .truncated: return "truncated TLV8"
            case .trailingByte: return "trailing byte in TLV8"
            }
        }
    }

    public static func encode(_ entries: [(kind: UInt8, value: Data)]) -> Data {
        var out = Data()
        for (kind, value) in entries {
            if value.isEmpty {
                out.append(kind)
                out.append(0)
                continue
            }
            var offset = 0
            while offset < value.count {
                let chunk = value.subdata(in: offset..<min(offset + 255, value.count))
                out.append(kind)
                out.append(UInt8(chunk.count))
                out.append(chunk)
                offset += chunk.count
            }
        }
        return out
    }

    public static func decode(_ data: Data) throws -> [UInt8: Data] {
        let bytes = [UInt8](data)
        var out: [UInt8: Data] = [:]
        var pos = 0
        while pos + 2 <= bytes.count {
            let kind = bytes[pos]
            let length = Int(bytes[pos + 1])
            let end = pos + 2 + length
            guard end <= bytes.count else { throw TLV8Error.truncated }
            out[kind, default: Data()].append(contentsOf: bytes[(pos + 2)..<end])
            pos = end
        }
        guard pos == bytes.count else { throw TLV8Error.trailingByte }
        return out
    }
}
