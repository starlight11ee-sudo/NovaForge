import Foundation

/// TLV8 as used by Apple's pair-setup: 1 byte type, 1 byte length,
/// values over 255 bytes are split into fragments of the same type.
/// Port of pairing/tlv8.py
enum TLV8 {
    enum Kind {
        static let method: UInt8 = 0
        static let identifier: UInt8 = 1
        static let salt: UInt8 = 2
        static let publicKey: UInt8 = 3
        static let proof: UInt8 = 4
        static let encryptedData: UInt8 = 5
        static let state: UInt8 = 6
        static let error: UInt8 = 7
        static let signature: UInt8 = 10
        static let info: UInt8 = 17
    }
    enum TLVError: Error { case truncated, trailingByte }

    static func encode(_ entries: [(UInt8, Data)]) -> Data {
        var out = Data()
        for (kind, value) in entries {
            if value.isEmpty { out.append(contentsOf: [kind, 0]); continue }
            var i = 0
            while i < value.count {
                let end = min(i + 255, value.count)
                out.append(contentsOf: [kind, UInt8(end - i)])
                out.append(value[value.startIndex + i ..< value.startIndex + end])
                i = end
            }
        }
        return out
    }

    static func decode(_ data: Data) throws -> [UInt8: Data] {
        var out: [UInt8: Data] = [:]
        let bytes = [UInt8](data)
        var pos = 0
        while pos + 2 <= bytes.count {
            let kind = bytes[pos], length = Int(bytes[pos + 1])
            let end = pos + 2 + length
            if end > bytes.count { throw TLVError.truncated }
            out[kind, default: Data()].append(contentsOf: bytes[pos + 2 ..< end])
            pos = end
        }
        if pos != bytes.count { throw TLVError.trailingByte }
        return out
    }
}
