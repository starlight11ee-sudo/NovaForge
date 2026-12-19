import Foundation

/// Mach-O code signatures, written the way the device-verified signers
/// did (and Apple's codesign does): an embedded SuperBlob with a
/// CodeDirectory v0x20400 (SHA-256, 16 KiB pages), the designated
/// requirement, XML + DER entitlements, and a detached CMS SignedData
/// carrying Apple's 1.2.840.113635.100.9.1/.2 cdhash attributes.
/// Port of: the original sign/codesign.py
///
/// Difference from the original: a thin Mach-O is signed in memory
/// (`signMachO` takes and returns whole `Data`) instead of streamed
/// page by page, so a big binary is held twice while it is signed.
/// Fat binaries keep their arm64 / arm64_32 slices and drop the rest,
/// exactly as the original; a single remaining slice is written thin.

public struct MachOSignError: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) {
        self.message = message
    }
    public var description: String { message }
}

/// What signs: the leaf certificate (DER), its key and the team.
/// The certificate chain (Apple WWDR intermediate + root) and the
/// common name the designated requirement names are derived from the
/// leaf certificate; signing throws if the leaf chains to an unknown
/// Apple CA.
public struct SigningIdentity {
    public let certDER: Data
    public let key: RSAKey
    public let teamID: String
    /// The chain above the leaf, or nil when it could not be derived
    /// (signing then throws). Empty when the caller supplied none.
    public let chain: [Data]?
    public let commonName: String
    /// RSA signature length in bytes (the modulus size), so the CMS
    /// size is known before anything is signed.
    let signatureLength: Int

    public init(certDER: Data, key: RSAKey, teamID: String) {
        self.certDER = certDER
        self.key = key
        self.teamID = teamID
        self.chain = try? MachOSign.chain(forLeaf: certDER)
        if let info: DERKit.CertInfo = try? DERKit.certInfo(der: certDER) {
            self.commonName = DERKit.nameValue(name: info.subject,
                                            oid: "2.5.4.3") ?? ""
        } else {
            self.commonName = ""
        }
        self.signatureLength = Self.modulusLength(key: key)
    }

    public init(certDER: Data, key: RSAKey, teamID: String,
                chain: [Data], commonName: String) {
        self.certDER = certDER
        self.key = key
        self.teamID = teamID
        self.chain = chain
        self.commonName = commonName
        self.signatureLength = Self.modulusLength(key: key)
    }

    private static func modulusLength(key: RSAKey) -> Int {
        guard let publicKey: Data = try? key.publicKeyPKCS1(),
              let top: DERKit.TLV = try? DERKit.read(publicKey).tlv,
              let children: [DERKit.TLV] = try? DERKit.children(of: top.content),
              let modulus: DERKit.TLV = children.first
        else { return 256 }
        var bytes: [UInt8] = [UInt8](modulus.content)
        while bytes.first == 0 { bytes.removeFirst() }
        return bytes.isEmpty ? 256 : bytes.count
    }
}

/// Per-binary inputs: identifier, entitlements (or nil for none), the
/// Info.plist and CodeResources bytes it seals (or nil).
public struct MachOSignTarget {
    public var identifier: String
    public var entitlements: [String: Any]?
    public var infoPlist: Data?
    public var codeResources: Data?

    public init(identifier: String, entitlements: [String: Any]? = nil,
                infoPlist: Data? = nil, codeResources: Data? = nil) {
        self.identifier = identifier
        self.entitlements = entitlements
        self.infoPlist = infoPlist
        self.codeResources = codeResources
    }
}

public enum MachOSign {
    static let pageShift: Int = 14
    static let pageSize: Int = 1 << 14

    private static let mhExecute: UInt32 = 2

    private static let magicRequirement: UInt32 = 0xfade_0c00
    private static let magicRequirements: UInt32 = 0xfade_0c01
    private static let magicCodeDirectory: UInt32 = 0xfade_0c02
    private static let magicEmbeddedSignature: UInt32 = 0xfade_0cc0
    private static let magicEntitlements: UInt32 = 0xfade_7171
    private static let magicDEREntitlements: UInt32 = 0xfade_7172
    private static let magicBlobWrapper: UInt32 = 0xfade_0b01

    static let slotCodeDirectory: Int = 0
    static let slotInfo: Int = 1
    static let slotRequirements: Int = 2
    static let slotResources: Int = 3
    static let slotEntitlements: Int = 5
    static let slotDEREntitlements: Int = 7
    static let slotSignature: Int = 0x10000

    /// The most of a Mach-O's load commands read for its header.
    private static let mostCommands: Int = 4 << 20
    /// arm64, arm64_32: the slices iOS can run.
    static let keepCPUs: [UInt32] = [0x0100_000c, 0x0200_000c]

    // MARK: - Public entry points

    /// Signs a thin or fat (32-bit header) Mach-O in memory, sealing no
    /// Info.plist / CodeResources. Bundle signing uses the target form.
    public static func signMachO(_ data: Data, identifier: String,
                                 entitlements: [String: Any]?,
                                 identity: SigningIdentity) throws -> Data {
        try signMachO(data,
                      target: MachOSignTarget(identifier: identifier,
                                              entitlements: entitlements),
                      identity: identity)
    }

    /// Signs a thin or fat (32-bit header) Mach-O in memory.
    public static func signMachO(_ data: Data, target: MachOSignTarget,
                                 identity: SigningIdentity) throws -> Data {
        try signMachOWithSuperBlob(data, target: target,
                                   identity: identity).data
    }

    /// A thin little-endian 64-bit Mach-O.
    public static func isThinMachO(_ data: Data) -> Bool {
        data.prefix(4) == Data([0xcf, 0xfa, 0xed, 0xfe])
    }

    public static func isMachO(_ data: Data) -> Bool {
        let magics: [[UInt8]] = [
            [0xcf, 0xfa, 0xed, 0xfe], [0xfe, 0xed, 0xfa, 0xcf],
            [0xce, 0xfa, 0xed, 0xfe], [0xfe, 0xed, 0xfa, 0xce],
            [0xca, 0xfe, 0xba, 0xbe], [0xca, 0xfe, 0xba, 0xbf],
        ]
        let head: [UInt8] = [UInt8](data.prefix(4))
        return magics.contains(head)
    }

    /// The UUID of a thin Mach-O (its first bytes are enough, when they
    /// hold the load commands), uppercase hex; nil when unreadable.
    public static func machoUUID(_ data: Data) -> String? {
        (try? MachOThinHeader(head: data, length: data.count))?.uuid
    }

    /// The entitlements dictionary inside a code signature's SuperBlob
    /// (empty when there is none).
    public static func entitlements(fromSuperBlob blob: Data) -> [String: Any] {
        for entry in superBlobBlobs(blob) where entry.slot == slotEntitlements {
            let inner: Data = entry.blob
            if inner.count >= 8, be32(inner, 0) == magicEntitlements {
                let length: Int = Int(be32(inner, 4))
                if length >= 8, length <= inner.count,
                   let plist: [String: Any] = Plist.parse(
                       inner.subdata(in: 8..<length)) {
                    return plist
                }
            }
            return [:]
        }
        return [:]
    }

    /// The embedded SuperBlob of a signed Mach-O (the arm64 slice's,
    /// for a fat one), or nil when it carries no signature.
    public static func superBlob(ofSignedMachO data: Data) -> Data? {
        guard let slices: [(cpu: UInt32, data: Data)] =
                try? thinSlices(data) else { return nil }
        let slice: Data = slices.first(where: { $0.cpu == 0x0100_000c })?.data
            ?? slices.first?.data ?? Data()
        guard let header: MachOThinHeader =
                try? MachOThinHeader(head: slice, length: slice.count),
              let signature = header.signature
        else { return nil }
        let start: Int = signature.dataOffset
        let end: Int = start + signature.dataSize
        guard start >= 0, end <= slice.count, signature.dataSize > 0
        else { return nil }
        return slice.subdata(in: start..<end)
    }

    // MARK: - Signing

    struct MachOSignResult {
        var data: Data
        /// The SuperBlob written (the arm64 slice's, for a fat binary),
        /// for checking the seal without re-reading the binary.
        var superBlob: Data
    }

    static func signMachOWithSuperBlob(
        _ data: Data, target: MachOSignTarget,
        identity: SigningIdentity) throws -> MachOSignResult {
        if data.count < 4 {
            throw MachOSignError("empty binary")
        }
        let magic: UInt32 = be32(data, 0)
        if magic == 0xcafe_babf {
            throw MachOSignError("64-bit fat binaries are not supported")
        }
        if magic != 0xcafe_babe {
            return try signThin(data, target: target, identity: identity)
        }
        let count: Int = Int(be32(data, 4))
        if count > 16 || data.count < 8 + count * 20 {
            throw MachOSignError("bad fat header")
        }
        var slices: [(cpu: UInt32, subtype: UInt32, align: Int,
                      result: MachOSignResult)] = []
        var i: Int = 0
        while i < count {
            let at: Int = 8 + i * 20
            let cpu: UInt32 = be32(data, at)
            let subtype: UInt32 = be32(data, at + 4)
            let offset: Int = Int(be32(data, at + 8))
            let size: Int = Int(be32(data, at + 12))
            let align: Int = Int(be32(data, at + 16))
            if offset < 0 || size < 0 || offset + size > data.count {
                throw MachOSignError("fat slice runs past the file")
            }
            if keepCPUs.contains(cpu) {
                if align > 24 {
                    throw MachOSignError("bad fat header")
                }
                let slice: Data = data.subdata(in: offset..<(offset + size))
                let signed: MachOSignResult = try signThin(
                    slice, target: target, identity: identity)
                slices.append((cpu, subtype, max(align, 4), signed))
            }
            // armv7 / x86 slices: iOS cannot run them, they are left out.
            i += 1
        }
        if slices.isEmpty {
            throw MachOSignError(
                "this IPA contains a 32-bit binary; iOS 27 cannot run it")
        }
        if slices.count == 1 {
            // One arm64 slice left: written thin, it carries its own
            // signature.
            return slices[0].result
        }
        var position: Int = 8 + slices.count * 20
        var placed: [Int] = []
        for slice in slices {
            let boundary: Int = 1 << slice.align
            position = (position + boundary - 1) & ~(boundary - 1)
            placed.append(position)
            position += slice.result.data.count
        }
        var out: Data = Data()
        out.reserveCapacity(position)
        out.append(be32Data(0xcafe_babe))
        out.append(be32Data(UInt32(slices.count)))
        for (index, slice) in slices.enumerated() {
            out.append(be32Data(slice.cpu))
            out.append(be32Data(slice.subtype))
            out.append(be32Data(UInt32(placed[index])))
            out.append(be32Data(UInt32(slice.result.data.count)))
            out.append(be32Data(UInt32(slice.align)))
        }
        for (index, slice) in slices.enumerated() {
            if out.count < placed[index] {
                out.append(Data(repeating: 0, count: placed[index] - out.count))
            }
            out.append(slice.result.data)
        }
        let chosen: MachOSignResult =
            slices.first(where: { $0.cpu == 0x0100_000c })?.result
            ?? slices[0].result
        return MachOSignResult(data: out, superBlob: chosen.superBlob)
    }

    /// Signs one architecture. The signature's size is known before any
    /// page is hashed (the CMS has the same size whatever it signs: an
    /// RSA signature is as long as the key, the signing time a
    /// fixed-width UTCTime), so the header announcing it is patched
    /// first and every page hashed once.
    private static func signThin(_ data: Data, target: MachOSignTarget,
                                 identity: SigningIdentity) throws
        -> MachOSignResult {
        let head: Data = headBytes(of: data)
        let mach: MachOThinHeader = try MachOThinHeader(
            head: head, length: data.count)
        let codeEnd: Int = try mach.codeEnd()
        let dataOffset: Int = (codeEnd + 15) & ~15
        if dataOffset > 0xffff_ffff {
            throw MachOSignError("the binary is too big to sign")
        }
        func sha(_ bytes: Data) -> Data { CryptoHelpers.sha256(bytes) }

        let req: Data = requirements(identifier: target.identifier,
                                     commonName: identity.commonName)
        var specials: [Int: Data] = [slotRequirements: sha(req)]
        if let info: Data = target.infoPlist {
            specials[slotInfo] = sha(info)
        }
        if let resources: Data = target.codeResources {
            specials[slotResources] = sha(resources)
        }
        var blobs: [(slot: Int, blob: Data)] = [(slotRequirements, req)]
        var flags: UInt64 = 0
        if let entitlements: [String: Any] = target.entitlements {
            let xml: Data = blob(magic: magicEntitlements,
                                 payload: try SortedPlistXML.data(entitlements))
            let derEnt: Data = blob(magic: magicDEREntitlements,
                                    payload: try derEntitlements(entitlements))
            specials[slotEntitlements] = sha(xml)
            specials[slotDEREntitlements] = sha(derEnt)
            blobs.append((slotEntitlements, xml))
            blobs.append((slotDEREntitlements, derEnt))
        }
        if mach.filetype == mhExecute {
            flags = 1
            if let entitlements: [String: Any] = target.entitlements {
                if plistBoolTrue(entitlements["com.apple.private.amfi.can-load-cdhash"]) {
                    flags |= 0x100
                }
                if plistBoolTrue(entitlements["com.apple.private.amfi.can-execute-cdhash"]) {
                    flags |= 0x200
                }
            }
        }
        let execBase: Int = mach.text.fileOffset
        let execLimit: Int = mach.text.fileOffset + mach.text.fileSize

        func directory(pages: [Data]) -> Data {
            codeDirectory(identifier: target.identifier, team: identity.teamID,
                          codeLimit: dataOffset, specials: specials,
                          pages: pages, execBase: execBase,
                          execLimit: execLimit, execFlags: flags)
        }

        let pageCount: Int = (dataOffset + pageSize - 1) / pageSize
        let blank: Data = directory(
            pages: [Data](repeating: Data(repeating: 0, count: 32),
                          count: pageCount))
        let wrapperLength: Int = 8 + (try cms(blank, identity: identity,
                                              sign: false)).count
        let size: Int = (12 + 8 * (blobs.count + 2) + blank.count
            + wrapperLength
            + blobs.reduce(0) { $0 + $1.blob.count } + 15) & ~15
        let patched: Data = try mach.patched(dataOffset: dataOffset,
                                             dataSize: size)

        // The signed file up to its signature: the patched head, the
        // original's bytes after it up to codeEnd, zeros to dataOffset.
        var out: Data = Data()
        out.reserveCapacity(dataOffset + size)
        out.append(patched.prefix(min(patched.count, codeEnd)))
        if patched.count < codeEnd {
            out.append(data.subdata(in: patched.count..<codeEnd))
        }
        if out.count < dataOffset {
            out.append(Data(repeating: 0, count: dataOffset - out.count))
        }
        var hashes: [Data] = []
        hashes.reserveCapacity(pageCount)
        var page: Int = 0
        while page < pageCount {
            let start: Int = page * pageSize
            let end: Int = min(start + pageSize, dataOffset)
            hashes.append(sha(out.subdata(in: start..<end)))
            page += 1
        }
        let directoryData: Data = directory(pages: hashes)
        blobs.append((slotSignature,
                      blob(magic: magicBlobWrapper,
                           payload: try cms(directoryData, identity: identity,
                                            sign: true))))
        blobs.append((slotCodeDirectory, directoryData))
        var superBlob: Data = makeSuperBlob(blobs)
        if superBlob.count % 16 != 0 {
            superBlob.append(Data(repeating: 0,
                                  count: 16 - superBlob.count % 16))
        }
        if superBlob.count != size {
            throw MachOSignError(
                "the signature of \(target.identifier) came out at "
                + "\(superBlob.count) bytes, not \(size)")
        }
        out.append(superBlob)
        return MachOSignResult(data: out, superBlob: superBlob)
    }

    /// A thin Mach-O's first bytes: a page at least, and its load
    /// commands with room for one more.
    private static func headBytes(of data: Data) -> Data {
        var want: Int = min(data.count, pageSize)
        if data.count >= 24 {
            let commands: Int = min(32 + Int(le32(data, 20)) + 16,
                                    data.count, mostCommands)
            want = max(want, commands)
        }
        return data.prefix(want)
    }

    // MARK: - Blobs

    private static func blob(magic: UInt32, payload: Data) -> Data {
        var out: Data = be32Data(magic)
        out.append(be32Data(UInt32(payload.count + 8)))
        out.append(payload)
        return out
    }

    private static func padded(_ raw: Data) -> Data {
        var out: Data = be32Data(UInt32(raw.count))
        out.append(raw)
        if out.count % 4 != 0 {
            out.append(Data(repeating: 0, count: 4 - out.count % 4))
        }
        return out
    }

    /// identifier "X" and anchor apple generic and certificate
    /// leaf[subject.CN] = "CN" and certificate
    /// 1[field.1.2.840.113635.100.6.2.1] exists
    private static func requirements(identifier: String,
                                     commonName: String) -> Data {
        let wwdr: Data = Data([0x2a, 0x86, 0x48, 0x86, 0xf7,
                               0x63, 0x64, 0x06, 0x02, 0x01])
        func words(_ values: [UInt32]) -> Data {
            var out: Data = Data()
            for value in values { out.append(be32Data(value)) }
            return out
        }
        var expr: Data = Data()
        expr.append(words([1]))
        expr.append(words([6, 2]))
        expr.append(padded(Data(identifier.utf8)))
        expr.append(words([6, 15]))
        expr.append(words([6, 11, 0]))
        expr.append(padded(Data("subject.CN".utf8)))
        expr.append(words([1]))
        expr.append(padded(Data(commonName.utf8)))
        expr.append(words([14, 1]))
        expr.append(padded(wwdr))
        expr.append(words([0]))
        let inner: Data = blob(magic: magicRequirement, payload: expr)
        var out: Data = words([magicRequirements, UInt32(20 + inner.count),
                               1, 3, 20])
        out.append(inner)
        return out
    }

    private static func codeDirectory(identifier: String, team: String,
                                      codeLimit: Int,
                                      specials: [Int: Data], pages: [Data],
                                      execBase: Int, execLimit: Int,
                                      execFlags: UInt64) -> Data {
        let ident: Data = Data(identifier.utf8) + Data([0])
        let teamBytes: Data = team.isEmpty ? Data() : Data(team.utf8) + Data([0])
        let highest: Int = specials.keys.max() ?? 0
        let header: Int = 0x58
        let teamOffset: Int = team.isEmpty ? 0 : header + ident.count
        let hashOffset: Int = header + ident.count + teamBytes.count
            + highest * 32
        let total: Int = hashOffset + pages.count * 32
        var out: Data = Data()
        out.reserveCapacity(total)
        for value in [magicCodeDirectory, UInt32(total), 0x20400, 0,
                      UInt32(hashOffset), UInt32(header), UInt32(highest),
                      UInt32(pages.count), UInt32(codeLimit)] {
            out.append(be32Data(value))
        }
        out.append(Data([32, 2, 0, UInt8(pageShift)]))
        for value in [UInt32(0), 0, UInt32(teamOffset), 0] {
            out.append(be32Data(value))
        }
        for value in [UInt64(0), UInt64(execBase), UInt64(execLimit),
                      execFlags] {
            out.append(be64Data(value))
        }
        out.append(ident)
        out.append(teamBytes)
        var slot: Int = highest
        while slot >= 1 {
            out.append(specials[slot] ?? Data(repeating: 0, count: 32))
            slot -= 1
        }
        for page in pages {
            out.append(page)
        }
        return out
    }

    private static func makeSuperBlob(
        _ blobs: [(slot: Int, blob: Data)]) -> Data {
        let sorted: [(slot: Int, blob: Data)] = blobs.sorted {
            $0.slot < $1.slot
        }
        let indexSize: Int = 12 + 8 * sorted.count
        var index: Data = Data()
        var body: Data = Data()
        for entry in sorted {
            index.append(be32Data(UInt32(entry.slot)))
            index.append(be32Data(UInt32(indexSize + body.count)))
            body.append(entry.blob)
        }
        var out: Data = Data()
        out.append(be32Data(magicEmbeddedSignature))
        out.append(be32Data(UInt32(indexSize + body.count)))
        out.append(be32Data(UInt32(sorted.count)))
        out.append(index)
        out.append(body)
        return out
    }

    /// The (slot, blob) entries of a SuperBlob; empty when it is not one.
    static func superBlobBlobs(_ blob: Data) -> [(slot: Int, blob: Data)] {
        guard blob.count >= 12, be32(blob, 0) == magicEmbeddedSignature
        else { return [] }
        let count: Int = Int(be32(blob, 8))
        guard count >= 0, count <= 64, blob.count >= 12 + count * 8
        else { return [] }
        var out: [(slot: Int, blob: Data)] = []
        var i: Int = 0
        while i < count {
            let slot: Int = Int(be32(blob, 12 + i * 8))
            let offset: Int = Int(be32(blob, 16 + i * 8))
            if offset >= 0, offset + 8 <= blob.count {
                let length: Int = Int(be32(blob, offset + 4))
                if length >= 8, offset + length <= blob.count {
                    out.append((slot, blob.subdata(
                        in: offset..<(offset + length))))
                }
            }
            i += 1
        }
        return out
    }

    /// The thin slices of a Mach-O worth checking: itself when thin,
    /// the arm64 / arm64_32 slices when fat.
    static func thinSlices(_ data: Data) throws
        -> [(cpu: UInt32, data: Data)] {
        if data.count < 4 {
            throw MachOSignError("empty binary")
        }
        let magic: UInt32 = be32(data, 0)
        if magic == 0xcafe_babf {
            throw MachOSignError("64-bit fat binaries are not supported")
        }
        if magic != 0xcafe_babe {
            return [(data.count >= 8 ? le32(data, 4) : 0, data)]
        }
        let count: Int = Int(be32(data, 4))
        if count > 16 || data.count < 8 + count * 20 {
            throw MachOSignError("bad fat header")
        }
        var out: [(cpu: UInt32, data: Data)] = []
        var i: Int = 0
        while i < count {
            let at: Int = 8 + i * 20
            let cpu: UInt32 = be32(data, at)
            let offset: Int = Int(be32(data, at + 8))
            let size: Int = Int(be32(data, at + 12))
            if offset < 0 || size < 0 || offset + size > data.count {
                throw MachOSignError("fat slice runs past the file")
            }
            if keepCPUs.contains(cpu) {
                out.append((cpu, data.subdata(in: offset..<(offset + size))))
            }
            i += 1
        }
        return out
    }

    // MARK: - DER entitlements

    private static func derEntitlements(_ entitlements: [String: Any]) throws
        -> Data {
        DERKit.tlv(tag: 0x70, content: DERKit.integer(1)
            + DERKit.tlv(tag: 0xb0, content: try derEntries(entitlements)))
    }

    private static func derEntries(_ dict: [String: Any]) throws -> Data {
        var out: Data = Data()
        for key in dict.keys.sorted() {
            let value: Any = dict[key] ?? ""
            out.append(DERKit.sequence([DERKit.utf8(key), try derValue(value)]))
        }
        return out
    }

    private static func derValue(_ value: Any) throws -> Data {
        if Plist.isBoolValue(value) {
            let flag: Bool = (value as? NSNumber)?.boolValue
                ?? (value as? Bool) ?? false
            return DERKit.tlv(tag: 0x01, content: Data([flag ? 0xff : 0]))
        }
        if let text: String = value as? String {
            return DERKit.utf8(text)
        }
        if let data: Data = value as? Data {
            return DERKit.octets(data)
        }
        if let number: NSNumber = value as? NSNumber {
            let kind: String = String(cString: number.objCType)
            if kind == "d" || kind == "f" {
                throw MachOSignError(
                    "entitlement value \(number) cannot be encoded")
            }
            let integer: Int64 = number.int64Value
            if integer < 0 {
                throw MachOSignError("negative entitlement integer")
            }
            return DERKit.integer(UInt64(integer))
        }
        if let list: [Any] = plistArray(value) {
            var content: Data = Data()
            for item in list {
                content.append(try derValue(item))
            }
            return DERKit.tlv(tag: 0x30, content: content)
        }
        if let dict: [String: Any] = Plist.asDict(value) {
            return DERKit.tlv(tag: 0xb0, content: try derEntries(dict))
        }
        throw MachOSignError("entitlement value \(value) cannot be encoded")
    }

    static func plistArray(_ value: Any) -> [Any]? {
        if let list: [Any] = value as? [Any] { return list }
        if let list: NSArray = value as? NSArray {
            var out: [Any] = []
            for item in list { out.append(item) }
            return out
        }
        return nil
    }

    static func plistBoolTrue(_ value: Any?) -> Bool {
        guard let value: Any = value, Plist.isBoolValue(value) else {
            return false
        }
        if let number: NSNumber = value as? NSNumber {
            return number.boolValue
        }
        return (value as? Bool) ?? false
    }

    // MARK: - CMS

    private static func attribute(_ oid: String, _ values: [Data]) -> Data {
        DERKit.sequence([DERKit.oid(oid), DERKit.setOf(values)])
    }

    private static func algorithm(_ oid: String) -> Data {
        DERKit.sequence([DERKit.oid(oid), DERKit.null()])
    }

    /// Detached CMS SignedData over the CodeDirectory. `sign` false: the
    /// same structure with a blank signature, to learn its size without
    /// the RSA operation.
    private static func cms(_ directory: Data, identity: SigningIdentity,
                            sign: Bool) throws -> Data {
        guard let chain: [Data] = identity.chain else {
            throw MachOSignError(
                "Apple certificate chains to an unknown Apple CA.")
        }
        let digest: Data = CryptoHelpers.sha256(directory)
        let info: DERKit.CertInfo
        do {
            info = try DERKit.certInfo(der: identity.certDER)
        } catch {
            throw MachOSignError("the signing certificate cannot be read")
        }
        let issuerAndSerial: Data = DERKit.sequence([info.issuer, info.serial])
        let cdhashes: Data = try SortedPlistXML.data(
            ["cdhashes": [digest.prefix(20)]])
        let attributes: [Data] = [
            attribute("1.2.840.113549.1.9.3",
                      [DERKit.oid("1.2.840.113549.1.7.1")]),
            attribute("1.2.840.113549.1.9.5",
                      [DERKit.utcTime(unixSeconds: Date().timeIntervalSince1970)]),
            attribute("1.2.840.113549.1.9.4", [DERKit.octets(digest)]),
            attribute("1.2.840.113635.100.9.2",
                      [DERKit.sequence([DERKit.oid("2.16.840.1.101.3.4.2.1"),
                                     DERKit.octets(digest)])]),
            attribute("1.2.840.113635.100.9.1", [DERKit.octets(cdhashes)]),
        ].sorted(by: { $0.lexicographicallyPrecedes($1) })
        let signed: Data = DERKit.setOf(attributes)
        let signature: Data
        if sign {
            signature = try identity.key.signSHA256(signed)
        } else {
            signature = Data(repeating: 0, count: identity.signatureLength)
        }
        var attributesJoined: Data = Data()
        for entry in attributes { attributesJoined.append(entry) }
        let signer: Data = DERKit.sequence([
            DERKit.integer(1),
            issuerAndSerial,
            algorithm("2.16.840.1.101.3.4.2.1"),
            DERKit.context(0, content: attributesJoined),
            algorithm("1.2.840.113549.1.1.1"),
            DERKit.octets(signature),
        ])
        let certs: [Data] = ([identity.certDER] + chain).sorted(
            by: { $0.lexicographicallyPrecedes($1) })
        var certsJoined: Data = Data()
        for cert in certs { certsJoined.append(cert) }
        let signedData: Data = DERKit.sequence([
            DERKit.integer(1),
            DERKit.setOf([algorithm("2.16.840.1.101.3.4.2.1")]),
            DERKit.sequence([DERKit.oid("1.2.840.113549.1.7.1")]),
            DERKit.context(0, content: certsJoined),
            DERKit.setOf([signer]),
        ])
        return DERKit.sequence([
            DERKit.oid("1.2.840.113549.1.7.2"),
            DERKit.context(0, content: signedData),
        ])
    }

    // MARK: - Certificate chain

    /// The WWDR intermediate and root above a leaf certificate, matched
    /// by issuer/subject name as the original matched them.
    static func chain(forLeaf leaf: Data) throws -> [Data] {
        let leafInfo: DERKit.CertInfo = try DERKit.certInfo(der: leaf)
        for encoded in MachOChainCerts.intermediates {
            guard let cert: Data = Data(base64Encoded: encoded),
                  let info: DERKit.CertInfo = try? DERKit.certInfo(der: cert),
                  info.subject == leafInfo.issuer
            else { continue }
            var chain: [Data] = [cert]
            for rootEncoded in MachOChainCerts.roots {
                guard let root: Data = Data(base64Encoded: rootEncoded),
                      let rootInfo: DERKit.CertInfo =
                        try? DERKit.certInfo(der: root),
                      rootInfo.subject == info.issuer
                else { continue }
                chain.append(root)
                break
            }
            return chain
        }
        throw MachOSignError("Apple certificate chains to an unknown Apple CA.")
    }

    // MARK: - Byte helpers

    static func le32(_ data: Data, _ offset: Int) -> UInt32 {
        let base: Int = data.startIndex + offset
        return UInt32(data[base]) | UInt32(data[base + 1]) << 8
            | UInt32(data[base + 2]) << 16 | UInt32(data[base + 3]) << 24
    }

    static func le64(_ data: Data, _ offset: Int) -> UInt64 {
        var value: UInt64 = 0
        var i: Int = 7
        while i >= 0 {
            value = (value << 8) | UInt64(data[data.startIndex + offset + i])
            i -= 1
        }
        return value
    }

    static func be32(_ data: Data, _ offset: Int) -> UInt32 {
        let base: Int = data.startIndex + offset
        return UInt32(data[base]) << 24 | UInt32(data[base + 1]) << 16
            | UInt32(data[base + 2]) << 8 | UInt32(data[base + 3])
    }

    private static func be32Data(_ value: UInt32) -> Data {
        Data([UInt8((value >> 24) & 0xff), UInt8((value >> 16) & 0xff),
              UInt8((value >> 8) & 0xff), UInt8(value & 0xff)])
    }

    private static func be64Data(_ value: UInt64) -> Data {
        var bytes: [UInt8] = []
        var shift: Int = 56
        while shift >= 0 {
            bytes.append(UInt8((value >> UInt64(shift)) & 0xff))
            shift -= 8
        }
        return Data(bytes)
    }
}

/// Apple's WWDR intermediates (G3, G4, G5, G6, G2, in the order the
/// original tried them) and roots, embedded as data: the CMS signature
/// carries the chain, and there is no certificate store to read on the
/// device. Extracted from the original's certs/*.cer files.
private enum MachOChainCerts {
    static let intermediates: [String] = [
        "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",
    ]
    static let roots: [String] = [
        "MIIEuzCCA6OgAwIBAgIBAjANBgkqhkiG9w0BAQUFADBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMDYwNDI1MjE0MDM2WhcNMzUwMjA5MjE0MDM2WjBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDkkakJH5HbHkdQ6wXtXnmELes2oldMVeyLGYne+Uts9QerIjAC6Bg++FAJ039BqJj50cpmnCRrEdCju+QbKsMflZ56DKRHi1vUFjczy8QPTc4UadHJGXL1XQ7Vf1+b8iUDulWPTV0N8WQ1IxVLFVkds5T39pyez1C6wVhQZ48ItCD3y6wsIG9wtj8BMIy3Q88PnT3zK0koGsj+zrW5DtleHNbLPbU6rfQPDgCSC7EhFi501TwN22IWq6NxkkdTVcGvL0Gz+PvjcM3mo0xFfh9Ma1CWQYnEdGILEINBhzOKgbEwWOxaBDKMaLOPHd5lc/9nXmW8Sdh2nzMUZaF3lMktAgMBAAGjggF6MIIBdjAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUK9BpR5R2Cf70a40uQKb3R01/CF4wHwYDVR0jBBgwFoAUK9BpR5R2Cf70a40uQKb3R01/CF4wggERBgNVHSAEggEIMIIBBDCCAQAGCSqGSIb3Y2QFATCB8jAqBggrBgEFBQcCARYeaHR0cHM6Ly93d3cuYXBwbGUuY29tL2FwcGxlY2EvMIHDBggrBgEFBQcCAjCBthqBs1JlbGlhbmNlIG9uIHRoaXMgY2VydGlmaWNhdGUgYnkgYW55IHBhcnR5IGFzc3VtZXMgYWNjZXB0YW5jZSBvZiB0aGUgdGhlbiBhcHBsaWNhYmxlIHN0YW5kYXJkIHRlcm1zIGFuZCBjb25kaXRpb25zIG9mIHVzZSwgY2VydGlmaWNhdGUgcG9saWN5IGFuZCBjZXJ0aWZpY2F0aW9uIHByYWN0aWNlIHN0YXRlbWVudHMuMA0GCSqGSIb3DQEBBQUAA4IBAQBcNplMLXi37Yyb3PN3m/J20ncwT8EfhYOFG5k9RzfyqZtAjizUsZAS2L70c5vu0mQPy3lPNNiiPvl4/2vIB+x9OYOLUyDTOMSxv5pPCmv/K/xZpwUJfBdAVhEedNO3iyM7R6PVbyTi69G3cN8PReEnyvFteO3ntRcXqNx+IjXKJdXZD9Zr1KIkIxH3oayPc4FgxhtbCS+SsvhESPBgOJ4V9T0mZyCKM2r3DYLP3uujL/lTaltkwGMzd/c6ByxW69oPIQ7aunMZT7XZNn/Bh1XZp5m5MkL72NVxnn6hUrcbvZNCJBIqxw8dtk2cXmPIS4AXUKqK1drk/NAJBzewdXUh",
        "MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBSb290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtfTjjTuxxEtX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySrMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gAMGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkLF1vLUagM6BgD56KyKA==",
    ]
}

/// A thin Mach-O's header: its first bytes and its size.
struct MachOThinHeader {
    struct Segment {
        var vmSize: Int
        var fileOffset: Int
        var fileSize: Int
        var commandOffset: Int
    }

    let head: Data
    let length: Int
    let filetype: UInt32
    let commandCount: Int
    let commandsSize: Int
    let text: Segment
    let linkedit: Segment
    let lastFileOffset: Int
    let firstSection: Int?
    let signature: (commandOffset: Int, dataOffset: Int, dataSize: Int)?
    let uuid: String?

    init(head: Data, length: Int) throws {
        if head.count < 32 {
            throw MachOSignError("truncated Mach-O")
        }
        let magic: [UInt8] = [UInt8](head.prefix(4))
        if magic == [0xce, 0xfa, 0xed, 0xfe]
            || magic == [0xfe, 0xed, 0xfa, 0xce] {
            throw MachOSignError(
                "this IPA contains a 32-bit binary; iOS 27 cannot run it")
        }
        if magic != [0xcf, 0xfa, 0xed, 0xfe] {
            throw MachOSignError("not a little-endian 64-bit Mach-O")
        }
        self.head = head
        self.length = length
        filetype = MachOSign.le32(head, 12)
        commandCount = Int(MachOSign.le32(head, 16))
        commandsSize = Int(MachOSign.le32(head, 20))
        let end: Int = 32 + commandsSize
        if end > head.count {
            throw MachOSignError("Mach-O load commands run past the file")
        }
        var text: Segment?
        var linkedit: Segment?
        var last: Int = 0
        var firstSection: Int?
        var signature: (commandOffset: Int, dataOffset: Int, dataSize: Int)?
        var uuid: String?
        var offset: Int = 32
        var command: Int = 0
        while command < commandCount {
            if offset + 8 > end {
                throw MachOSignError("truncated load command")
            }
            let kind: UInt32 = MachOSign.le32(head, offset)
            let size: Int = Int(MachOSign.le32(head, offset + 4))
            if size < 8 || offset + size > end {
                throw MachOSignError("bad load command size")
            }
            if kind == 0x19 {  // LC_SEGMENT_64
                if size < 72 {
                    throw MachOSignError("bad load command size")
                }
                let name: [UInt8] = [UInt8](
                    head.subdata(in: (offset + 8)..<(offset + 24)))
                let segment: Segment = Segment(
                    vmSize: try Self.intValue(MachOSign.le64(head, offset + 32)),
                    fileOffset: try Self.intValue(
                        MachOSign.le64(head, offset + 40)),
                    fileSize: try Self.intValue(
                        MachOSign.le64(head, offset + 48)),
                    commandOffset: offset)
                if segment.fileSize > 0 {
                    last = max(last, segment.fileOffset)
                }
                let sections: Int = Int(MachOSign.le32(head, offset + 64))
                var section: Int = 0
                while section < sections {
                    let at: Int = offset + 72 + section * 80
                    if at + 80 > offset + size { break }
                    let sectionOffset: Int = Int(MachOSign.le32(head, at + 48))
                    if sectionOffset != 0 {
                        firstSection = firstSection.map {
                            min($0, sectionOffset)
                        } ?? sectionOffset
                    }
                    section += 1
                }
                if name.starts(with: [UInt8]("__TEXT".utf8) + [0]) {
                    text = segment
                } else if name.starts(with: [UInt8]("__LINKEDIT".utf8) + [0]) {
                    linkedit = segment
                }
            } else if kind == 0x1d, size >= 16 {  // LC_CODE_SIGNATURE
                signature = (offset, Int(MachOSign.le32(head, offset + 8)),
                             Int(MachOSign.le32(head, offset + 12)))
            } else if kind == 0x1b, size >= 24 {  // LC_UUID
                let bytes: [UInt8] = [UInt8](
                    head.subdata(in: (offset + 8)..<(offset + 24)))
                uuid = bytes.map { String(format: "%02X", Int($0)) }.joined()
            }
            offset += size
            command += 1
        }
        guard let textSegment: Segment = text else {
            throw MachOSignError("no __TEXT segment")
        }
        guard let linkeditSegment: Segment = linkedit else {
            throw MachOSignError("no __LINKEDIT segment")
        }
        self.text = textSegment
        self.linkedit = linkeditSegment
        lastFileOffset = last
        self.firstSection = firstSection
        self.signature = signature
        self.uuid = uuid
    }

    private static func intValue(_ value: UInt64) throws -> Int {
        if value > UInt64(Int.max) {
            throw MachOSignError("Mach-O segment is too big")
        }
        return Int(value)
    }

    /// Where the code ends and a new signature may go.
    func codeEnd() throws -> Int {
        if linkedit.fileOffset != lastFileOffset {
            throw MachOSignError(
                "__LINKEDIT is not the last segment; "
                + "this binary cannot be re-signed safely")
        }
        let linkeditEnd: Int = linkedit.fileOffset + linkedit.fileSize
        if let signature = signature {
            if signature.dataOffset + signature.dataSize != length
                || linkeditEnd != length {
                throw MachOSignError(
                    "the existing signature is not at the end of the binary")
            }
            return signature.dataOffset
        }
        if linkeditEnd != length {
            throw MachOSignError("the binary has data after __LINKEDIT")
        }
        return length
    }

    /// The head with the load commands announcing a signature of
    /// `dataSize` bytes at `dataOffset`.
    func patched(dataOffset: Int, dataSize: Int) throws -> Data {
        var bytes: [UInt8] = [UInt8](head)
        func put32(_ offset: Int, _ value: UInt32) {
            bytes[offset] = UInt8(value & 0xff)
            bytes[offset + 1] = UInt8((value >> 8) & 0xff)
            bytes[offset + 2] = UInt8((value >> 16) & 0xff)
            bytes[offset + 3] = UInt8((value >> 24) & 0xff)
        }
        func put64(_ offset: Int, _ value: UInt64) {
            var i: Int = 0
            while i < 8 {
                bytes[offset + i] = UInt8((value >> UInt64(8 * i)) & 0xff)
                i += 1
            }
        }
        if let signature = signature {
            put32(signature.commandOffset + 8, UInt32(dataOffset))
            put32(signature.commandOffset + 12, UInt32(dataSize))
        } else {
            let at: Int = 32 + commandsSize
            guard let first: Int = firstSection, first >= at + 16,
                  bytes.count >= at + 16
            else {
                throw MachOSignError("no room for a signature load command")
            }
            put32(16, UInt32(commandCount + 1))
            put32(20, UInt32(commandsSize + 16))
            put32(at, 0x1d)
            put32(at + 4, 16)
            put32(at + 8, UInt32(dataOffset))
            put32(at + 12, UInt32(dataSize))
        }
        let size: Int = (dataOffset - linkedit.fileOffset) + dataSize
        let vmSize: Int = max(linkedit.vmSize, (size + 16383) & ~16383)
        put64(linkedit.commandOffset + 32, UInt64(vmSize))
        put64(linkedit.commandOffset + 48, UInt64(size))
        return Data(bytes)
    }
}

/// XML plist with keys sorted (recursively), as codesign writes plists.
/// Foundation's serializer does not promise key order, and the bytes
/// are hashed into the signature, so they are written here directly.
/// Values must be plist types (String, Data, Bool, numbers, Date,
/// arrays, dictionaries).
enum SortedPlistXML {
    static func data(_ value: Any) throws -> Data {
        var out: String = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
            + "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            + "<plist version=\"1.0\">\n"
        try write(value, indent: 0, into: &out)
        out += "</plist>\n"
        return Data(out.utf8)
    }

    private static func write(_ value: Any, indent: Int,
                              into out: inout String) throws {
        let pad: String = String(repeating: "\t", count: indent)
        if Plist.isBoolValue(value) {
            let flag: Bool = (value as? NSNumber)?.boolValue
                ?? (value as? Bool) ?? false
            out += pad + (flag ? "<true/>\n" : "<false/>\n")
            return
        }
        if let text: String = value as? String {
            out += pad + "<string>" + escape(text) + "</string>\n"
            return
        }
        if let data: Data = value as? Data {
            out += pad + "<data>" + data.base64EncodedString() + "</data>\n"
            return
        }
        if let date: Date = value as? Date {
            let formatter: DateFormatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
            out += pad + "<date>" + formatter.string(from: date)
                + "</date>\n"
            return
        }
        if let number: NSNumber = value as? NSNumber {
            let kind: String = String(cString: number.objCType)
            if kind == "d" || kind == "f" {
                out += pad + "<real>" + realText(number.doubleValue)
                    + "</real>\n"
            } else if kind == "Q" {
                out += pad + "<integer>\(number.uint64Value)</integer>\n"
            } else {
                out += pad + "<integer>\(number.int64Value)</integer>\n"
            }
            return
        }
        if let list: [Any] = MachOSign.plistArray(value) {
            if list.isEmpty {
                out += pad + "<array/>\n"
                return
            }
            out += pad + "<array>\n"
            for item in list {
                try write(item, indent: indent + 1, into: &out)
            }
            out += pad + "</array>\n"
            return
        }
        if let dict: [String: Any] = Plist.asDict(value) {
            if dict.isEmpty {
                out += pad + "<dict/>\n"
                return
            }
            out += pad + "<dict>\n"
            for key in dict.keys.sorted() {
                out += pad + "\t<key>" + escape(key) + "</key>\n"
                try write(dict[key] ?? "", indent: indent + 1, into: &out)
            }
            out += pad + "</dict>\n"
            return
        }
        throw MachOSignError("plist value \(value) cannot be encoded")
    }

    private static func realText(_ value: Double) -> String {
        if value == value.rounded(), abs(value) < 1e15 {
            return "\(Int64(value)).0"
        }
        return "\(value)"
    }

    private static func escape(_ text: String) -> String {
        var out: String = ""
        out.reserveCapacity(text.count)
        for character in text {
            switch character {
            case "&": out += "&amp;"
            case "<": out += "&lt;"
            case ">": out += "&gt;"
            case "\r": out += "&#13;"
            default: out.append(character)
            }
        }
        return out
    }
}
