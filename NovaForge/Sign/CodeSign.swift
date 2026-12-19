import Foundation
import Security
import CryptoKit

/// Mach-O code signatures, written as Apple's codesign does: an embedded SuperBlob with a CodeDirectory v0x20400
/// (SHA-256, 16 KiB pages), the designated requirement, XML + DER entitlements, and a detached CMS SignedData carrying
/// Apple's 1.2.840.113635.100.9.1/.2 cdhash attributes. Port of sign/codesign.py, step by step.
enum CodeSign {
    static let pageShift = 14
    static let page = 1 << 14

    static let lcSegment64: UInt32 = 0x19, lcCodeSignature: UInt32 = 0x1D, lcUUID: UInt32 = 0x1B
    static let mhExecute: UInt32 = 2
    static let magicRequirement: UInt32 = 0xFADE0C00, magicRequirements: UInt32 = 0xFADE0C01
    static let magicCodeDirectory: UInt32 = 0xFADE0C02, magicEmbedded: UInt32 = 0xFADE0CC0
    static let magicEntitlements: UInt32 = 0xFADE7171, magicDerEntitlements: UInt32 = 0xFADE7172, magicBlobWrapper: UInt32 = 0xFADE0B01
    static let slotRequirements = 2, slotInfo = 1, slotResources = 3, slotEntitlements = 5, slotDerEntitlements = 7
    static let slotCodeDirectory = 0, slotSignature = 0x10000
    static let mostCommands = 4 << 20
    static let keepCPUs: Set<UInt32> = [0x0100000C, 0x0200000C]   // arm64, arm64_32

    struct SignError: Error, LocalizedError { let message: String; var errorDescription: String? { message } }

    struct Identity { let leaf: Data; let chain: [Data]; let key: SecKey; let team: String; let commonName: String }
    struct Target {
        var identifier: String
        var entitlements: [String: Any]? = nil
        var infoPlist: Data? = nil
        var codeResources: Data? = nil
    }

    static let machoMagics: [[UInt8]] = [[0xcf, 0xfa, 0xed, 0xfe], [0xfe, 0xed, 0xfa, 0xcf], [0xce, 0xfa, 0xed, 0xfe],
                                         [0xfe, 0xed, 0xfa, 0xce], [0xca, 0xfe, 0xba, 0xbe], [0xca, 0xfe, 0xba, 0xbf]]
    static func isMachO(_ head: Data) -> Bool { head.count >= 4 && machoMagics.contains([UInt8](head.prefix(4))) }

    // MARK: byte helpers

    private static func b32(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)] }
    private static func b64(_ v: UInt64) -> [UInt8] { (0..<8).map { UInt8((v >> UInt64(56 - 8 * $0)) & 0xFF) } }
    private static func w(_ v: UInt32...) -> [UInt8] { v.flatMap(b32) }
    private static func le32(_ d: [UInt8], _ o: Int) -> Int { Int(d[o]) | Int(d[o + 1]) << 8 | Int(d[o + 2]) << 16 | Int(d[o + 3]) << 24 }
    private static func le64(_ d: [UInt8], _ o: Int) -> Int { le32(d, o) | le32(d, o + 4) << 32 }
    private static func put32(_ d: inout [UInt8], _ o: Int, _ v: Int) { for i in 0..<4 { d[o + i] = UInt8((v >> (8 * i)) & 0xFF) } }
    private static func put64(_ d: inout [UInt8], _ o: Int, _ v: Int) { for i in 0..<8 { d[o + i] = UInt8((v >> (8 * i)) & 0xFF) } }
    private static func sha(_ d: Data) -> Data { Data(SHA256.hash(data: d)) }
    private static func blob(_ magic: UInt32, _ payload: Data) -> Data { Data(b32(magic) + b32(UInt32(payload.count + 8))) + payload }
    private static func padded(_ raw: Data) -> [UInt8] {
        var out = b32(UInt32(raw.count)) + [UInt8](raw)
        out += [UInt8](repeating: 0, count: (4 - out.count % 4) % 4)
        return out
    }
    private static func lexLess(_ a: Data, _ b: Data) -> Bool { [UInt8](a).lexicographicallyPrecedes([UInt8](b)) }

    // MARK: Mach-O header

    struct Segment { var vmsize: Int, fileoff: Int, filesize: Int, cmdOffset: Int }

    struct Thin {
        let head: [UInt8]; let length: Int
        let filetype: Int, ncmds: Int, sizeofcmds: Int
        var text: Segment, linkedit: Segment
        var lastFileoff = 0
        var firstSection: Int?
        var signature: (off: Int, dataoff: Int, datasize: Int)?
        var uuid: String?

        init(head: [UInt8], length: Int) throws {
            guard head.count >= 32 else { throw SignError(message: "truncated Mach-O") }
            if Array(head[0..<4]) == [0xce, 0xfa, 0xed, 0xfe] || Array(head[0..<4]) == [0xfe, 0xed, 0xfa, 0xce] {
                throw SignError(message: "this IPA contains a 32-bit binary; iOS cannot run it")
            }
            guard Array(head[0..<4]) == [0xcf, 0xfa, 0xed, 0xfe] else { throw SignError(message: "not a little-endian 64-bit Mach-O") }
            self.head = head; self.length = length
            filetype = CodeSign.le32(head, 12); ncmds = CodeSign.le32(head, 16); sizeofcmds = CodeSign.le32(head, 20)
            let end = 32 + sizeofcmds
            guard end <= head.count else { throw SignError(message: "Mach-O load commands run past the file") }
            var textSeg: Segment?, linkSeg: Segment?
            var off = 32
            var last = 0
            var firstSec: Int?
            var sig: (Int, Int, Int)?
            var uuidText: String?
            for _ in 0..<ncmds {
                guard off + 8 <= end else { throw SignError(message: "truncated load command") }
                let cmd = CodeSign.le32(head, off), size = CodeSign.le32(head, off + 4)
                guard size >= 8, off + size <= end else { throw SignError(message: "bad load command size") }
                if UInt32(cmd) == CodeSign.lcSegment64 {
                    let name = Array(head[off + 8 ..< off + 24])
                    let seg = Segment(vmsize: CodeSign.le64(head, off + 32), fileoff: CodeSign.le64(head, off + 40),
                                      filesize: CodeSign.le64(head, off + 48), cmdOffset: off)
                    if seg.filesize > 0 { last = max(last, seg.fileoff) }
                    let nsects = CodeSign.le32(head, off + 64)
                    for i in 0..<nsects {
                        let s = off + 72 + i * 80
                        if s + 80 > off + size { break }
                        let o = CodeSign.le32(head, s + 48)
                        if o != 0 { firstSec = firstSec.map { min($0, o) } ?? o }
                    }
                    let nameText = String(decoding: name.prefix { $0 != 0 }, as: UTF8.self)
                    if nameText == "__TEXT" { textSeg = seg } else if nameText == "__LINKEDIT" { linkSeg = seg }
                } else if UInt32(cmd) == CodeSign.lcCodeSignature && size >= 16 {
                    sig = (off, CodeSign.le32(head, off + 8), CodeSign.le32(head, off + 12))
                } else if UInt32(cmd) == CodeSign.lcUUID && size >= 24 {
                    uuidText = head[off + 8 ..< off + 24].map { String(format: "%02X", $0) }.joined()
                }
                off += size
            }
            guard let t = textSeg else { throw SignError(message: "no __TEXT segment") }
            guard let l = linkSeg else { throw SignError(message: "no __LINKEDIT segment") }
            text = t; linkedit = l; lastFileoff = last; firstSection = firstSec
            signature = sig.map { (off: $0.0, dataoff: $0.1, datasize: $0.2) }; uuid = uuidText
        }

        func codeEnd() throws -> Int {
            if linkedit.fileoff != lastFileoff { throw SignError(message: "__LINKEDIT is not the last segment; this binary cannot be re-signed safely") }
            let linkeditEnd = linkedit.fileoff + linkedit.filesize
            if let s = signature {
                if s.dataoff + s.datasize != length || linkeditEnd != length { throw SignError(message: "the existing signature is not at the end of the binary") }
                return s.dataoff
            }
            if linkeditEnd != length { throw SignError(message: "the binary has data after __LINKEDIT") }
            return length
        }

        /// The head with the load commands announcing a signature of `datasize` bytes at `dataoff`.
        func patched(dataoff: Int, datasize: Int) throws -> [UInt8] {
            var d = head
            if let s = signature {
                CodeSign.put32(&d, s.off + 8, dataoff); CodeSign.put32(&d, s.off + 12, datasize)
            } else {
                let at = 32 + sizeofcmds
                guard let fs = firstSection, fs >= at + 16, d.count >= at + 16 else { throw SignError(message: "no room for a signature load command") }
                CodeSign.put32(&d, 16, ncmds + 1); CodeSign.put32(&d, 20, sizeofcmds + 16)
                CodeSign.put32(&d, at, Int(CodeSign.lcCodeSignature)); CodeSign.put32(&d, at + 4, 16)
                CodeSign.put32(&d, at + 8, dataoff); CodeSign.put32(&d, at + 12, datasize)
            }
            let size = (dataoff - linkedit.fileoff) + datasize
            let vmsize = max(linkedit.vmsize, (size + 16383) & ~16383)
            CodeSign.put64(&d, linkedit.cmdOffset + 32, vmsize)
            CodeSign.put64(&d, linkedit.cmdOffset + 48, size)
            return d
        }
    }

    static func machoUUID(_ data: Data) -> String? {
        let head = [UInt8](data.prefix(min(data.count, max(page, 0x10000))))
        return (try? Thin(head: head, length: data.count))?.uuid
    }

    // MARK: blobs

    /// identifier "X" and anchor apple generic and certificate leaf[subject.CN] = "CN" and certificate 1[field.1.2.840.113635.100.6.2.1] exists
    static func requirements(identifier: String, commonName: String) -> Data {
        let wwdr = Data([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x06, 0x02, 0x01])
        var e = w(1) + w(6, 2) + padded(Data(identifier.utf8)) + w(6, 15) + w(6, 11, 0) + padded(Data("subject.CN".utf8)) + w(1)
        e += padded(Data(commonName.utf8)) + w(14, 1) + padded(wwdr) + w(0)
        let inner = blob(magicRequirement, Data(e))
        return Data(w(magicRequirements, UInt32(20 + inner.count), 1, 3, 20)) + inner
    }

    static func plistXML(_ value: [String: Any]) -> Data {
        (try? PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0)) ?? Data()
    }

    private static func isBool(_ v: Any) -> Bool { CFGetTypeID(v as CFTypeRef) == CFBooleanGetTypeID() }

    private static func derValue(_ v: Any) throws -> Data {
        if isBool(v) { return DER.tlv(0x01, Data([(v as? Bool) == true ? 0xFF : 0x00])) }
        if let s = v as? String { return DER.utf8(s) }
        if let i = v as? Int {
            if i < 0 { throw SignError(message: "negative entitlement integer") }
            return DER.integer(i)
        }
        if let d = v as? Data { return DER.octets(d) }
        if let a = v as? [Any] { return DER.tlv(0x30, try a.reduce(Data()) { $0 + (try derValue($1)) }) }
        if let d = v as? [String: Any] { return DER.tlv(0xB0, try derEntries(d)) }
        throw SignError(message: "entitlement value \(v) cannot be encoded")
    }

    private static func derEntries(_ d: [String: Any]) throws -> Data {
        var out = Data()
        for k in d.keys.sorted(by: { [UInt8]($0.utf8).lexicographicallyPrecedes([UInt8]($1.utf8)) }) {
            out += DER.seq(DER.utf8(k), try derValue(d[k]!))
        }
        return out
    }

    static func derEntitlements(_ d: [String: Any]) throws -> Data { DER.tlv(0x70, DER.integer(1) + DER.tlv(0xB0, try derEntries(d))) }

    static func codeDirectory(identifier: String, team: String, codeLimit: Int, specials: [Int: Data], pages: [Data],
                              execBase: Int, execLimit: Int, execFlags: Int) -> Data {
        let ident = Data(identifier.utf8) + Data([0])
        let teamBytes = team.isEmpty ? Data() : Data(team.utf8) + Data([0])
        let highest = specials.keys.max() ?? 0
        let header = 0x58
        let teamOffset = team.isEmpty ? 0 : header + ident.count
        let hashOffset = header + ident.count + teamBytes.count + highest * 32
        let total = hashOffset + pages.count * 32
        var d = w(magicCodeDirectory, UInt32(total), 0x20400, 0, UInt32(hashOffset), UInt32(header), UInt32(highest), UInt32(pages.count), UInt32(codeLimit))
        d += [32, 2, 0, UInt8(pageShift)] + w(0, 0, UInt32(teamOffset), 0)
        d += b64(0) + b64(UInt64(execBase)) + b64(UInt64(execLimit)) + b64(UInt64(execFlags))
        var out = Data(d) + ident + teamBytes
        if highest > 0 { for slot in stride(from: highest, through: 1, by: -1) { out += specials[slot] ?? Data(count: 32) } }
        return out + pages.reduce(Data(), +)
    }

    static func superBlob(_ blobs: [(Int, Data)]) -> Data {
        let sorted = blobs.sorted { $0.0 < $1.0 }
        let indexSize = 12 + 8 * sorted.count
        var index = [UInt8](), body = Data()
        for (slot, payload) in sorted { index += w(UInt32(slot), UInt32(indexSize + body.count)); body += payload }
        return Data(w(magicEmbedded, UInt32(indexSize + body.count), UInt32(sorted.count)) + index) + body
    }

    // MARK: CMS

    private static func attribute(_ oid: String, _ values: Data...) -> Data { DER.seq(DER.oid(oid), DER.tlv(0x31, values.reduce(Data(), +))) }
    private static func algorithm(_ oid: String) -> Data { DER.seq(DER.oid(oid), DER.null) }

    /// Detached CMS SignedData over the CodeDirectory. `sign` false: the same structure with a blank signature, to
    /// learn its size without the RSA operation (an RSA signature is as long as the key, the time a fixed-width UTCTime).
    static func cms(_ cd: Data, _ id: Identity, sign: Bool) throws -> Data {
        let digest = sha(cd)
        let info = try DER.certInfo(id.leaf)
        let issuerAndSerial = DER.seq(info.issuer, info.serial)
        let cdhashes = plistXML(["cdhashes": [Data(digest.prefix(20))]])
        let attrs = [
            attribute("1.2.840.113549.1.9.3", DER.oid("1.2.840.113549.1.7.1")),
            attribute("1.2.840.113549.1.9.5", DER.utcTime(Int(Date().timeIntervalSince1970))),
            attribute("1.2.840.113549.1.9.4", DER.octets(digest)),
            attribute("1.2.840.113635.100.9.2", DER.seq(DER.oid("2.16.840.1.101.3.4.2.1"), DER.octets(digest))),
            attribute("1.2.840.113635.100.9.1", DER.octets(cdhashes)),
        ].sorted(by: lexLess)
        let signedSet = DER.tlv(0x31, attrs.reduce(Data(), +))
        let signature = sign ? try SigningKey.signSHA256(id.key, signedSet) : Data(count: SecKeyGetBlockSize(id.key))
        let signer = DER.seq(DER.integer(1), issuerAndSerial, algorithm("2.16.840.1.101.3.4.2.1"),
                             DER.ctx(0, attrs.reduce(Data(), +)), algorithm("1.2.840.113549.1.1.1"), DER.octets(signature))
        let certs = ([id.leaf] + id.chain).sorted(by: lexLess)
        let signedData = DER.seq(DER.integer(1), DER.tlv(0x31, algorithm("2.16.840.1.101.3.4.2.1")),
                                 DER.seq(DER.oid("1.2.840.113549.1.7.1")), DER.ctx(0, certs.reduce(Data(), +)), DER.tlv(0x31, signer))
        return DER.seq(DER.oid("1.2.840.113549.1.7.2"), DER.ctx(0, signedData))
    }

    // MARK: one architecture

    /// Signs one thin Mach-O (`src` starts at index 0), streaming the signed file to `write` page by page.
    /// The signature's size is known before any page is hashed, so the header that announces it is written first.
    @discardableResult
    static func signThin(_ src: Data, target: Target, identity: Identity, write: (Data) throws -> Void) throws -> Data {
        let length = src.count
        var headLen = min(length, page)
        if headLen >= 24 {
            let sizeofcmds = le32([UInt8](src.prefix(24)), 20)
            headLen = max(headLen, min(32 + sizeofcmds + 16, length, mostCommands))
        }
        let mach = try Thin(head: [UInt8](src.prefix(headLen)), length: length)
        let codeEnd = try mach.codeEnd()
        let dataoff = (codeEnd + 15) & ~15

        let req = requirements(identifier: target.identifier, commonName: identity.commonName)
        var specials: [Int: Data] = [slotRequirements: sha(req)]
        if let i = target.infoPlist { specials[slotInfo] = sha(i) }
        if let r = target.codeResources { specials[slotResources] = sha(r) }
        var blobs: [(Int, Data)] = [(slotRequirements, req)]
        var flags = 0
        if let ent = target.entitlements {
            let xml = blob(magicEntitlements, plistXML(ent))
            let derEnt = blob(magicDerEntitlements, try derEntitlements(ent))
            specials[slotEntitlements] = sha(xml); specials[slotDerEntitlements] = sha(derEnt)
            blobs += [(slotEntitlements, xml), (slotDerEntitlements, derEnt)]
        }
        if UInt32(mach.filetype) == mhExecute {
            flags = 1
            if let ent = target.entitlements {
                if (ent["com.apple.private.amfi.can-load-cdhash"] as? Bool) == true { flags |= 0x100 }
                if (ent["com.apple.private.amfi.can-execute-cdhash"] as? Bool) == true { flags |= 0x200 }
            }
        }
        let execBase = mach.text.fileoff, execLimit = mach.text.fileoff + mach.text.filesize
        guard dataoff <= 0xFFFF_FFFF else { throw SignError(message: "the binary is too big to sign") }

        func directory(_ pages: [Data]) -> Data {
            codeDirectory(identifier: target.identifier, team: identity.team, codeLimit: dataoff, specials: specials, pages: pages,
                          execBase: execBase, execLimit: execLimit, execFlags: flags)
        }
        let pageCount = (dataoff + page - 1) / page
        let blank = directory([Data](repeating: Data(count: 32), count: pageCount))
        let wrapperLen = 8 + (try cms(blank, identity, sign: false)).count
        let size = (12 + 8 * (blobs.count + 2) + blank.count + wrapperLen + blobs.reduce(0) { $0 + $1.1.count } + 15) & ~15
        let patched = try mach.patched(dataoff: dataoff, datasize: size)

        // The signed file up to its signature, a page at a time: the patched head, the original's bytes after it up to codeEnd, zeros.
        var headPart = Data(patched.prefix(min(patched.count, codeEnd)))
        var body = max(0, codeEnd - patched.count)
        var readPos = patched.count
        var hashes = [Data]()
        for i in 0..<pageCount {
            let want = min(dataoff - i * page, page)
            let n = min(want, headPart.count)
            var pageData = Data(headPart.prefix(n))
            headPart = Data(headPart.dropFirst(n))
            if n < want && body > 0 {
                let more = min(want - n, body)
                guard readPos + more <= length else { throw SignError(message: "the binary ends early") }
                pageData += src[readPos ..< readPos + more]
                readPos += more; body -= more
            }
            if pageData.count < want { pageData += Data(count: want - pageData.count) }
            hashes.append(sha(pageData))
            try write(pageData)
        }
        let cd = directory(hashes)
        blobs.append((slotSignature, blob(magicBlobWrapper, try cms(cd, identity, sign: true))))
        blobs.append((slotCodeDirectory, cd))
        var sb = superBlob(blobs)
        sb += Data(count: (16 - sb.count % 16) % 16)
        guard sb.count == size else { throw SignError(message: "the signature of \(target.identifier) came out at \(sb.count) bytes, not \(size)") }
        try write(sb)
        return sb
    }

    private static func signInMemory(_ data: Data, target: Target, identity: Identity) throws -> Data {
        var out = Data()
        try signThin(data, target: target, identity: identity) { out += $0 }
        return out
    }

    /// Signs `input` (a thin or fat Mach-O) into `output`. Thin files stream; fat files are rebuilt from their arm64 slices.
    static func signFile(input: URL, output: URL, target: Target, identity: Identity) throws {
        let data = try Data(contentsOf: input, options: .alwaysMapped)
        guard data.count >= 4 else { throw SignError(message: "empty binary") }
        FileManager.default.createFile(atPath: output.path, contents: nil)
        let handle = try FileHandle(forWritingTo: output)
        defer { try? handle.close() }
        let magic = (UInt32(data[0]) << 24) | (UInt32(data[1]) << 16) | (UInt32(data[2]) << 8) | UInt32(data[3])
        if magic == 0xCAFEBABF { throw SignError(message: "64-bit fat binaries are not supported") }
        if magic != 0xCAFEBABE {
            try signThin(data, target: target, identity: identity) { try handle.write(contentsOf: $0) }
            return
        }
        func be32(_ o: Int) -> Int { Int(data[o]) << 24 | Int(data[o + 1]) << 16 | Int(data[o + 2]) << 8 | Int(data[o + 3]) }
        let count = be32(4)
        guard count <= 16, data.count >= 8 + count * 20 else { throw SignError(message: "bad fat header") }
        var slices: [(cpu: Int, sub: Int, align: Int, data: Data)] = []
        for i in 0..<count {
            let base = 8 + i * 20
            let cpu = be32(base), sub = be32(base + 4), off = be32(base + 8), size = be32(base + 12), align = be32(base + 16)
            guard off + size <= data.count else { throw SignError(message: "fat slice runs past the file") }
            guard keepCPUs.contains(UInt32(truncatingIfNeeded: cpu)) else { continue }   // armv7 / x86 slices are left out
            slices.append((cpu, sub, max(align, 4), try signInMemory(Data(data[off ..< off + size]), target: target, identity: identity)))
        }
        guard !slices.isEmpty else { throw SignError(message: "this IPA contains a 32-bit binary; iOS cannot run it") }
        if slices.count == 1 { try handle.write(contentsOf: slices[0].data); return }   // one arm64 slice: written thin
        var pos = 8 + slices.count * 20
        var placed = [Int]()
        for s in slices { let boundary = 1 << s.align; pos = (pos + boundary - 1) & ~(boundary - 1); placed.append(pos); pos += s.data.count }
        var out = Data(w(0xCAFEBABE, UInt32(slices.count)))
        for (s, at) in zip(slices, placed) { out += Data(w(UInt32(s.cpu), UInt32(s.sub), UInt32(at), UInt32(s.data.count), UInt32(s.align))) }
        for (s, at) in zip(slices, placed) { out += Data(count: at - out.count); out += s.data }
        try handle.write(contentsOf: out)
    }
}
