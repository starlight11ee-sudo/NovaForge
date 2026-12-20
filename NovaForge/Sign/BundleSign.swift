import Compression
import CryptoKit
import Foundation

/// An IPA: find the bundles, rewrite identifiers, embed profiles, sign
/// deepest-first, seal CodeResources, check the result, write the IPA.
/// Port of: the original sign/bundle.py, plus the orchestration helpers
/// the original's main module wrapped around it (child bundle ids,
/// profile entitlements, the LiveContainer copy transform).
///
/// Memory: the whole IPA is held as `Data`, unchanged entries are
/// copied over still compressed, and only what signing changes is kept
/// decompressed (plists, profiles, symlinks, Mach-O binaries). The
/// original streamed thin binaries from the archive as it signed them;
/// here a binary is held whole (and its signed form, and its deflated
/// form while it is written), so a several-hundred-megabyte IPA needs
/// roughly its own size plus a few times its largest binary. Entries
/// compressed with anything but stored/deflate are refused (the
/// original's zip reader also knew bzip2/lzma).

public struct BundleSignError: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) {
        self.message = message
    }
    public var description: String { message }
}

public enum BundleKind: String {
    case app
    case appExtension = "extension"
    case framework
}

/// One bundle inside an IPA. `path` is its zip prefix, for example
/// "Payload/Example.app/".
public struct BundleInfo {
    public let path: String
    public let bundleID: String
    public let name: String
    public let isExtension: Bool
    public let executableName: String
    public let kind: BundleKind
    public let version: String

    public init(path: String, bundleID: String, name: String,
                isExtension: Bool, executableName: String,
                kind: BundleKind = .app, version: String = "") {
        self.path = path
        self.bundleID = bundleID
        self.name = name
        self.isExtension = isExtension
        self.executableName = executableName
        self.kind = kind
        self.version = version
    }
}

/// What the portal produced for one app or extension bundle: its new
/// bundle id, its provisioning profile, and the entitlements to sign
/// with. Nil entitlements are derived from the profile (its
/// Entitlements, with application-identifier and team-identifier set
/// for the new id), as the original's signing flow derived them.
public struct BundleAssignment {
    public var newBundleID: String
    public var profile: Data
    public var entitlements: [String: Any]?

    public init(newBundleID: String, profile: Data,
                entitlements: [String: Any]? = nil) {
        self.newBundleID = newBundleID
        self.profile = profile
        self.entitlements = entitlements
    }
}

/// The original plan's extras: Info.plist keys to set per bundle
/// (keyed by original bundle id; ALTAppGroups, ALTCertificateID and
/// the like) and files to add or replace by zip path
/// (ALTCertificate.p12 and the like).
public struct BundleSignExtras {
    public var infoEditsByBundleID: [String: [String: Any]]
    public var addFiles: [(path: String, data: Data)]

    public init(infoEditsByBundleID: [String: [String: Any]] = [:],
                addFiles: [(path: String, data: Data)] = []) {
        self.infoEditsByBundleID = infoEditsByBundleID
        self.addFiles = addFiles
    }
}

public enum IPASigner {
    // MARK: - Inspecting

    /// The bundles in an IPA, the main app first, then the rest by path.
    /// Frameworks are included (they need no assignment); a bundle is
    /// listed only when its Info.plist reads and its executable exists.
    public static func bundles(inIPAAt url: URL) throws -> [BundleInfo] {
        let archive: IPALightArchive = try IPALightArchive(url: url)
        let found: [IPABundle] = try archive.bundles()
        guard let main: IPABundle = found.first(where: {
            $0.kind == .app && $0.depth == 1
        }) else {
            throw BundleSignError("no app found in Payload/")
        }
        let rest: [IPABundle] = found.filter { $0.dir != main.dir }
        return ([main] + rest).map { bundle in
            BundleInfo(path: bundle.dir + "/", bundleID: bundle.id,
                       name: bundle.name,
                       isExtension: bundle.kind == .appExtension,
                       executableName: bundle.executable,
                       kind: bundle.kind, version: bundle.version)
        }
    }

    /// The entitlements a bundle's executable was originally signed
    /// with (empty when unknown or unsigned). `bundlePath` is a
    /// `BundleInfo.path`; empty means the main app. The signing flow
    /// reads this to decide whether the app asks for more memory.
    public static func originalEntitlements(inIPAAt url: URL,
                                            bundlePath: String = "") throws
        -> [String: Any] {
        let archive: IPALightArchive = try IPALightArchive(url: url)
        let found: [IPABundle] = try archive.bundles()
        let wanted: String = bundlePath.hasSuffix("/")
            ? String(bundlePath.dropLast()) : bundlePath
        let bundle: IPABundle?
        if wanted.isEmpty {
            bundle = found.first(where: { $0.kind == .app && $0.depth == 1 })
        } else {
            bundle = found.first(where: { $0.dir == wanted })
        }
        guard let target: IPABundle = bundle else {
            throw BundleSignError("no bundle at \(bundlePath) in this IPA")
        }
        guard let executable: Data = try archive.data(
            named: target.dir + "/" + target.executable),
            let superBlob: Data = MachOSign.superBlob(ofSignedMachO: executable)
        else { return [:] }
        return MachOSign.entitlements(fromSuperBlob: superBlob)
    }

    // MARK: - Profiles and bundle ids

    /// The plist inside a .mobileprovision (CMS-wrapped).
    public static func profilePlist(_ profile: Data) throws -> [String: Any] {
        let startMarker: Data = Data("<?xml".utf8)
        let endMarker: Data = Data("</plist>".utf8)
        guard let start: Range<Data.Index> = profile.range(of: startMarker),
              let end: Range<Data.Index> = profile.range(
                  of: endMarker, options: .backwards),
              start.lowerBound < end.upperBound,
              let plist: [String: Any] = Plist.parse(
                  profile.subdata(in: start.lowerBound..<end.upperBound))
        else {
            throw BundleSignError("profile has no plist")
        }
        return plist
    }

    /// A profile's Entitlements dictionary (empty when it has none).
    public static func profileEntitlements(_ profile: Data) throws
        -> [String: Any] {
        let plist: [String: Any] = try profilePlist(profile)
        return Plist.dict(plist, "Entitlements") ?? [:]
    }

    /// The bundle id a profile is for: its application-identifier
    /// without the team prefix. Nil when the profile names none.
    public static func profileAppID(_ profile: Data) throws -> String? {
        let entitlements: [String: Any] = try profileEntitlements(profile)
        guard let appID: String =
                Plist.optString(entitlements, "application-identifier"),
              let dot: String.Index = appID.firstIndex(of: ".")
        else { return nil }
        let rest: String = String(appID[appID.index(after: dot)...])
        return rest.isEmpty ? nil : rest
    }

    /// When a provisioning profile ends, when it says.
    public static func profileExpiration(_ profile: Data) throws -> Date? {
        let plist: [String: Any] = try profilePlist(profile)
        if let date: Date = plist["ExpirationDate"] as? Date {
            return date
        }
        if let date: NSDate = plist["ExpirationDate"] as? NSDate {
            return date as Date
        }
        return nil
    }

    /// A child bundle's new id. With the default main id
    /// (original + team id) the team id goes at the very end of the
    /// child's own original id: com.app.ext.TEAMID, never in the
    /// middle (com.app.TEAMID.ext). With a reused main App ID the
    /// child stays under that id, keeping the part after the main
    /// app's old id, or only its last component.
    public static func childBundleID(mainOld: String, mainNew: String,
                                     bundleID: String,
                                     teamID: String = "") -> String {
        let isDefaultMain = !teamID.isEmpty
            && mainNew == mainOld + "." + teamID
        if bundleID.hasPrefix(mainOld + ".") {
            if isDefaultMain {
                return bundleID.hasSuffix("." + teamID)
                    ? bundleID : bundleID + "." + teamID
            }
            return mainNew + "." + String(
                bundleID.dropFirst(mainOld.count + 1))
        }
        var last: String = "ext"
        if let dot: String.Index = bundleID.lastIndex(of: ".") {
            let tail: String = String(bundleID[bundleID.index(after: dot)...])
            if !tail.isEmpty { last = tail }
        } else if !bundleID.isEmpty {
            last = bundleID
        }
        if isDefaultMain {
            return mainOld + "." + last + "." + teamID
        }
        return mainNew + "." + last
    }

    /// The main app's default new id: its own id with the team id
    /// appended, unless it already ends with it.
    public static func defaultBundleID(original: String,
                                       teamID: String) -> String {
        original.hasSuffix("." + teamID) ? original : original + "." + teamID
    }

    // MARK: - Signing

    /// Signs an IPA. `assignments` is keyed by original bundle id and
    /// must cover every app and extension bundle (frameworks need
    /// none and are signed with their own identifier, no profile, no
    /// entitlements); with `removeExtensions` the main app's PlugIns/
    /// and Extensions/ are dropped first and need no assignment.
    /// Frameworks/libraries holding only 32-bit code are left out.
    /// The result is checked before it is finished; on any failure
    /// the partial output is removed and the error thrown.
    public static func sign(ipaAt url: URL, outputURL: URL,
                            identity: SigningIdentity,
                            assignments: [String: BundleAssignment],
                            removeExtensions: Bool,
                            progress: @escaping (String) -> Void) throws {
        try sign(ipaAt: url, outputURL: outputURL, identity: identity,
                 assignments: assignments, removeExtensions: removeExtensions,
                 extras: BundleSignExtras(), progress: progress)
    }

    /// `sign` with the original plan's extras (Info.plist edits and
    /// added files).
    public static func sign(ipaAt url: URL, outputURL: URL,
                            identity: SigningIdentity,
                            assignments: [String: BundleAssignment],
                            removeExtensions: Bool,
                            extras: BundleSignExtras,
                            progress: @escaping (String) -> Void) throws {
        if url.standardizedFileURL == outputURL.standardizedFileURL {
            throw BundleSignError("the signed IPA cannot replace the original")
        }
        progress("Reading \(url.lastPathComponent)")
        let ipa: IPAWorkingCopy = try IPAWorkingCopy(url: url,
                                                     progress: progress)
        let mainBefore: IPABundle = try ipa.mainApp()
        let gone: [String] = ipa.dropUnsupported()
        if !gone.isEmpty {
            let names: [String] = gone.map { path in
                let trimmed: String = path.hasSuffix("/")
                    ? String(path.dropLast()) : path
                return trimmed.split(separator: "/").last.map(String.init)
                    ?? trimmed
            }
            NovaLog.log("sign: left out files that only hold 32-bit code: "
                + names.joined(separator: ", "))
            progress("Left out 32-bit-only code: " + names.joined(separator: ", "))
        }
        if ipa.files[mainBefore.dir + "/" + mainBefore.executable] == nil {
            throw BundleSignError(
                "this IPA contains a 32-bit binary; iOS 27 cannot run it")
        }
        if removeExtensions {
            let removed: Int = try ipa.dropExtensions()
            if removed > 0 {
                NovaLog.log("sign: removed extensions (\(removed) files)")
                progress("Removed extensions")
            }
        }
        for added in extras.addFiles {
            if added.path.hasPrefix("/")
                || added.path.split(separator: "/").contains("..") {
                throw BundleSignError("unsafe path to add: \(added.path)")
            }
            ipa.put(added.path, data: added.data)
        }

        var bundles: [IPABundle] = try ipa.bundles()
        // Identifier rewrites and Info.plist edits first: parents seal
        // children. Assignments are matched by original bundle id.
        var assignmentByDir: [String: BundleAssignment] = [:]
        for index in bundles.indices {
            let bundle: IPABundle = bundles[index]
            var info: [String: Any] = bundle.info
            var changed: Bool = false
            if bundle.kind != .framework,
               let assignment: BundleAssignment = assignments[bundle.id] {
                assignmentByDir[bundle.dir] = assignment
                if bundle.id != assignment.newBundleID {
                    info["CFBundleIdentifier"] = assignment.newBundleID
                    if let tasks: [Any] =
                        MachOSign.plistArray(
                            info["BGTaskSchedulerPermittedIdentifiers"] ?? "") {
                        info["BGTaskSchedulerPermittedIdentifiers"] =
                            tasks.map { task -> Any in
                                guard let text: String = task as? String,
                                      let range: Range<String.Index> =
                                        text.range(of: bundle.id)
                                else { return task }
                                return text.replacingCharacters(
                                    in: range, with: assignment.newBundleID)
                            }
                    }
                    bundles[index].id = assignment.newBundleID
                    changed = true
                }
            }
            if let edits: [String: Any] =
                extras.infoEditsByBundleID[bundle.id] {
                for (key, value) in edits {
                    info[key] = value
                }
                changed = true
            }
            if changed {
                try ipa.writeInfo(dir: bundle.dir, info: info)
                bundles[index].info = info
            }
        }
        for bundle in bundles where bundle.kind != .framework {
            if assignmentByDir[bundle.dir] == nil {
                throw BundleSignError(
                    "no profile was prepared for \(bundle.name) (\(bundle.id))")
            }
        }

        let writer: ZipWriter = try ZipWriter(url: outputURL)
        do {
            progress("Signing \(bundles.count) bundles")
            try signBundles(ipa: ipa, bundles: bundles,
                            assignmentByDir: assignmentByDir,
                            identity: identity, writer: writer,
                            progress: progress)
            progress("Checking the signature")
            try verifySigned(ipa: ipa, bundles: bundles)
            progress("Writing \(outputURL.lastPathComponent)")
            try ipa.writeRemaining(writer: writer)
            let size: Int = try writer.finish()
            NovaLog.log("sign: wrote \(outputURL.lastPathComponent) "
                + "(\(size) bytes)")
            progress("Signed \(outputURL.lastPathComponent)")
        } catch {
            writer.abort()
            try? FileManager.default.removeItem(at: outputURL)
            throw error
        }
    }

    /// Deepest first (parents seal their children), a depth at a time:
    /// the bundles of one depth never contain one another.
    private static func signBundles(
        ipa: IPAWorkingCopy, bundles: [IPABundle],
        assignmentByDir: [String: BundleAssignment],
        identity: SigningIdentity, writer: ZipWriter,
        progress: (String) -> Void) throws {
        let dirs: [String] = bundles.map { $0.dir }
        let depths: [Int] = Array(Set(bundles.map { $0.depth })).sorted(
            by: { $0 > $1 })
        var done: Int = 0
        for depth in depths {
            let level: [IPABundle] = bundles.filter { $0.depth == depth }
            for bundle in level {
                if let assignment: BundleAssignment =
                    assignmentByDir[bundle.dir] {
                    ipa.put(bundle.dir + "/embedded.mobileprovision",
                            data: assignment.profile)
                }
            }
            // Loose Mach-O files (dylibs, helpers) of these bundles.
            var loose: [String] = []
            for bundle in level {
                let prefix: String = bundle.dir + "/"
                let main: String = prefix + bundle.executable
                let nested: [String] = dirs
                    .filter { $0.hasPrefix(prefix) }
                    .map { $0 + "/" }
                for path in ipa.files.keys.sorted()
                where path.hasPrefix(prefix) {
                    guard let entry: IPABundleEntry = ipa.files[path]
                    else { continue }
                    if path != main, !entry.symlink,
                       !nested.contains(where: { path.hasPrefix($0) }),
                       MachOSign.isMachO(entry.data) {
                        loose.append(path)
                    }
                }
            }
            for path in loose {
                let name: String = path.split(separator: "/").last
                    .map(String.init) ?? path
                let uuid: String? = ipa.files[path].flatMap {
                    MachOSign.machoUUID($0.data)
                }
                let target: MachOSignTarget = MachOSignTarget(
                    identifier: uuid.map { "\(name)-\($0)" } ?? name)
                do {
                    try ipa.signEntry(writer: writer, path: path,
                                      target: target, identity: identity,
                                      sealed: true)
                } catch {
                    throw BundleSignError("\(path): \(error)")
                }
            }
            // Each bundle's seal, then its executable (the app's own is
            // sealed by no one: not hashed).
            for bundle in level {
                let resources: Data = try ipa.codeResources(
                    dir: bundle.dir, executable: bundle.executable)
                let info: Data? = ipa.files[bundle.dir + "/Info.plist"]?.data
                let assignment: BundleAssignment? =
                    assignmentByDir[bundle.dir]
                var entitlements: [String: Any]?
                if let assignment: BundleAssignment = assignment {
                    if let given: [String: Any] = assignment.entitlements {
                        entitlements = given
                    } else {
                        var derived: [String: Any] =
                            try profileEntitlements(assignment.profile)
                        derived["application-identifier"] =
                            identity.teamID + "." + assignment.newBundleID
                        derived["com.apple.developer.team-identifier"] =
                            identity.teamID
                        entitlements = derived
                    }
                }
                let target: MachOSignTarget = MachOSignTarget(
                    identifier: bundle.id, entitlements: entitlements,
                    infoPlist: info, codeResources: resources)
                let main: String = bundle.dir + "/" + bundle.executable
                do {
                    try ipa.signEntry(writer: writer, path: main,
                                      target: target, identity: identity,
                                      sealed: depth > 1)
                } catch {
                    throw BundleSignError("\(main): \(error)")
                }
                let resourcesPath: String =
                    bundle.dir + "/_CodeSignature/CodeResources"
                let oldMode: UInt32 = ipa.files[resourcesPath]?.mode ?? 0o644
                ipa.put(resourcesPath, data: resources, mode: oldMode,
                        hashed: true)
            }
            done += level.count
            progress("Signed \(done) of \(bundles.count) bundles")
        }
    }

    /// Checks the Info.plist and CodeResources slots of each main
    /// executable against the final bytes: a bundle edited after it
    /// was signed fails here, before an install. (Page hashes are not
    /// hashed a second time: on a big app that doubled the signing
    /// time. `verify(ipaAt:)` checks them.)
    private static func verifySigned(ipa: IPAWorkingCopy,
                                     bundles: [IPABundle]) throws {
        for bundle in bundles {
            let main: String = bundle.dir + "/" + bundle.executable
            guard let entry: IPABundleEntry = ipa.files[main],
                  !entry.signature.isEmpty,
                  let facts: CodeDirectoryFacts = codeDirectoryFacts(
                      inSuperBlob: entry.signature)
            else {
                throw BundleSignError("\(main): no CodeDirectory")
            }
            if let slot: Data = facts.slotHash(MachOSign.slotInfo),
               let info: IPABundleEntry =
                   ipa.files[bundle.dir + "/Info.plist"],
               CryptoHelpers.sha256(info.data) != slot {
                throw BundleSignError("\(main): Info.plist slot mismatch")
            }
            if let slot: Data = facts.slotHash(MachOSign.slotResources),
               let resources: IPABundleEntry = ipa.files[
                   bundle.dir + "/_CodeSignature/CodeResources"],
               CryptoHelpers.sha256(resources.data) != slot {
                throw BundleSignError("\(main): CodeResources slot mismatch")
            }
        }
    }

    // MARK: - Verifying a signed IPA

    /// Checks every bundle's code signature against the IPA's bytes:
    /// the CodeDirectory identifier, the Info.plist / CodeResources /
    /// requirements / entitlements slots, and every page hash.
    /// Returns human-readable results; throws on the first failure.
    /// The CMS signature's cryptography is not verified.
    public static func verify(ipaAt url: URL) throws -> [String] {
        let archive: IPALightArchive = try IPALightArchive(url: url)
        let bundles: [IPABundle] = try archive.bundles()
        var lines: [String] = []
        for bundle in bundles {
            let main: String = bundle.dir + "/" + bundle.executable
            guard let executable: Data = try archive.data(named: main)
            else {
                throw BundleSignError("\(main): missing executable")
            }
            let slices: [(cpu: UInt32, data: Data)]
            do {
                slices = try MachOSign.thinSlices(executable)
            } catch {
                throw BundleSignError("\(main): \(error)")
            }
            if slices.isEmpty {
                throw BundleSignError("\(main): no arm64 slice")
            }
            for slice in slices {
                lines.append(try verifySlice(
                    slice.data, bundle: bundle, archive: archive))
            }
            if bundle.kind != .framework {
                if archive.entries[bundle.dir
                    + "/embedded.mobileprovision"] != nil {
                    lines.append("\(bundle.dir)/: embedded provisioning "
                        + "profile present")
                } else {
                    lines.append("\(bundle.dir)/: no embedded provisioning "
                        + "profile")
                }
            }
        }
        lines.append("All \(bundles.count) bundles verified")
        return lines
    }

    private static func verifySlice(_ slice: Data, bundle: IPABundle,
                                    archive: IPALightArchive) throws
        -> String {
        let main: String = bundle.dir + "/" + bundle.executable
        guard let superBlob: Data = MachOSign.superBlob(ofSignedMachO: slice),
              let facts: CodeDirectoryFacts =
                  codeDirectoryFacts(inSuperBlob: superBlob)
        else {
            throw BundleSignError("\(main): no CodeDirectory")
        }
        if facts.identifier != bundle.id {
            throw BundleSignError(
                "\(main): CodeDirectory identifier \(facts.identifier) "
                + "is not \(bundle.id)")
        }
        func checkSlot(_ slot: Int, _ data: Data?, _ what: String) throws {
            guard let expected: Data = facts.slotHash(slot) else { return }
            if expected.allSatisfy({ $0 == 0 }) { return }
            guard let data: Data = data else {
                throw BundleSignError("\(main): \(what) is missing")
            }
            if facts.hash(data) != expected {
                throw BundleSignError("\(main): \(what) slot mismatch")
            }
        }
        let infoData: Data? = try archive.data(
            named: bundle.dir + "/Info.plist")
        try checkSlot(MachOSign.slotInfo, infoData, "Info.plist")
        let resourcesData: Data? = try archive.data(
            named: bundle.dir + "/_CodeSignature/CodeResources")
        try checkSlot(MachOSign.slotResources, resourcesData, "CodeResources")
        let blobs: [(slot: Int, blob: Data)] =
            MachOSign.superBlobBlobs(superBlob)
        for (slot, what) in [(MachOSign.slotRequirements, "requirements"),
                             (MachOSign.slotEntitlements, "entitlements"),
                             (MachOSign.slotDEREntitlements,
                              "DER entitlements")] {
            let blob: Data? = blobs.first(where: { $0.slot == slot })?.blob
            try checkSlot(slot, blob, what)
        }
        // Every page hash.
        if facts.codeLimit > slice.count {
            throw BundleSignError("\(main): signature runs past the binary")
        }
        var page: Int = 0
        while page < facts.pageCount {
            let start: Int = page * facts.pageSize
            let end: Int = min(start + facts.pageSize, facts.codeLimit)
            if start >= end {
                throw BundleSignError("\(main): bad CodeDirectory pages")
            }
            let expected: Data = facts.pageHash(page)
            if facts.hash(slice.subdata(in: start..<end)) != expected {
                throw BundleSignError(
                    "\(main): page \(page) hash mismatch")
            }
            page += 1
        }
        let cms: Bool = blobs.contains {
            $0.slot == MachOSign.slotSignature
        }
        return "\(bundle.dir)/: identifier \(facts.identifier), "
            + "\(facts.pageCount) pages verified"
            + (cms ? ", CMS signature present" : ", no CMS signature")
    }

    // MARK: - LiveContainer copy

    /// LiveContainer2 / LiveContainer3 made from LiveContainer as
    /// LiveContainer makes them, for a store it does not know: the
    /// copy is renamed (bundle id com.kdt.<name>, URL scheme
    /// <name> lowercased, grey icon, the executable renamed with a
    /// new UUID), and what LiveContainer leaves out of its copies is
    /// dropped. Writes the transformed, still-unsigned IPA; sign it
    /// afterwards with an assignment for com.kdt.<name>. The copies
    /// share LiveContainer's app group (the same team).
    public static func makeLiveContainerCopy(
        ipaAt url: URL, outputURL: URL, name: String, teamID: String,
        progress: @escaping (String) -> Void) throws {
        if url.standardizedFileURL == outputURL.standardizedFileURL {
            throw BundleSignError("the copy cannot replace the original")
        }
        if name.isEmpty || name.contains("/") || name.contains(" ") {
            throw BundleSignError("bad copy name: \(name)")
        }
        progress("Reading \(url.lastPathComponent)")
        let ipa: IPAWorkingCopy = try IPAWorkingCopy(url: url,
                                                     progress: progress)
        let app: IPABundle = try ipa.mainApp()
        var info: [String: Any] = app.info
        info["CFBundleDisplayName"] = name
        info["CFBundleName"] = name
        info["CFBundleIdentifier"] = "com.kdt." + name
        var firstType: [String: Any] = [:]
        if let types: [Any] = MachOSign.plistArray(
            info["CFBundleURLTypes"] ?? ""),
           let first: Any = types.first,
           let dict: [String: Any] = Plist.asDict(first) {
            firstType = dict
        }
        firstType["CFBundleURLSchemes"] = [name.lowercased()]
        info["CFBundleURLTypes"] = [firstType]
        for key in ["UTExportedTypeDeclarations", "INIntentsSupported",
                    "NSUserActivityTypes"] {
            info.removeValue(forKey: key)
        }
        info["CFBundleIconName"] = "AppIconGrey"
        let iconFiles: [(String, [String])] = [
            ("CFBundleIcons", ["AppIconGrey60x60"]),
            ("CFBundleIcons~ipad", ["AppIconGrey60x60", "AppIconGrey76x76"]),
        ]
        for (key, files) in iconFiles {
            var icons: [String: Any] = Plist.dict(info, key) ?? [:]
            icons["CFBundlePrimaryIcon"] = [
                "CFBundleIconFiles": files,
                "CFBundleIconName": "AppIconGrey",
            ] as [String: Any]
            info[key] = icons
        }
        info["PrimaryLiveContainerTeamId"] = teamID

        // What LiveContainer leaves out of its own copies.
        let leavesOut: [String] = [
            "PlugIns/", "Frameworks/SideStoreSupport.framework/",
            "Frameworks/SideStore.framework/",
            "Frameworks/SideStoreApp.framework/",
            "Intents.intentdefinition", "ViewApp.intentdefinition",
            "Metadata.appintents/", "Metadata.appintents",
        ]
        let gone: [String] = leavesOut.map { app.dir + "/" + $0 }
        ipa.files = ipa.files.filter { path, _ in
            !gone.contains(where: { path.hasPrefix($0) })
        }
        ipa.order = ipa.order.filter { path in
            !gone.contains(where: { path.hasPrefix($0) })
        }

        // The executable takes the copy's name and a new UUID (two
        // copies of one app must not share it).
        let oldPath: String = app.dir + "/" + app.executable
        let newPath: String = app.dir + "/" + name
        guard let entry: IPABundleEntry = ipa.files[oldPath] else {
            throw BundleSignError("\(oldPath): missing executable")
        }
        let executableData: Data = entry.data.isEmpty
            ? try ipa.decompressed(entry) : entry.data
        ipa.files.removeValue(forKey: oldPath)
        ipa.order = ipa.order.map { $0 == oldPath ? newPath : $0 }
        if !ipa.order.contains(newPath) {
            ipa.order.append(newPath)
        }
        ipa.files[newPath] = IPABundleEntry(
            data: newUUID(executableData), mode: entry.mode)
        info["CFBundleExecutable"] = name
        try ipa.writeInfo(dir: app.dir, info: info)

        let writer: ZipWriter = try ZipWriter(url: outputURL)
        do {
            progress("Writing \(outputURL.lastPathComponent)")
            try ipa.writeRemaining(writer: writer)
            let size: Int = try writer.finish()
            NovaLog.log("sign: wrote \(name) copy "
                + "\(outputURL.lastPathComponent) (\(size) bytes)")
            progress("Wrote \(name) copy")
        } catch {
            writer.abort()
            try? FileManager.default.removeItem(at: outputURL)
            throw error
        }
    }

    /// The Mach-O with a new LC_UUID in each architecture.
    private static func newUUID(_ macho: Data) -> Data {
        var bytes: [UInt8] = [UInt8](macho)
        func thin(at base: Int) {
            if base + 32 > bytes.count { return }
            if Array(bytes[base..<(base + 4)]) != [0xcf, 0xfa, 0xed, 0xfe] {
                return
            }
            func le32(_ offset: Int) -> Int {
                Int(bytes[offset]) | Int(bytes[offset + 1]) << 8
                    | Int(bytes[offset + 2]) << 16
                    | Int(bytes[offset + 3]) << 24
            }
            let commands: Int = le32(base + 16)
            var offset: Int = base + 32
            var i: Int = 0
            while i < commands {
                if offset + 8 > bytes.count { return }
                let kind: Int = le32(offset)
                let size: Int = le32(offset + 4)
                if kind == 0x1b, size >= 24, offset + 24 <= bytes.count {
                    let fresh: [UInt8] = [UInt8](
                        CryptoMore.randomData(count: 16))
                    var j: Int = 0
                    while j < 16 {
                        bytes[offset + 8 + j] = fresh[j]
                        j += 1
                    }
                }
                if size < 8 { return }
                offset += size
                i += 1
            }
        }
        if bytes.count >= 4,
           Array(bytes[0..<4]) == [0xca, 0xfe, 0xba, 0xbe] {
            func be32(_ offset: Int) -> Int {
                Int(bytes[offset]) << 24 | Int(bytes[offset + 1]) << 16
                    | Int(bytes[offset + 2]) << 8 | Int(bytes[offset + 3])
            }
            if bytes.count >= 8 {
                let count: Int = be32(4)
                var i: Int = 0
                while i < count, 8 + i * 20 + 12 <= bytes.count {
                    thin(at: be32(8 + i * 20 + 8))
                    i += 1
                }
            }
        } else {
            thin(at: 0)
        }
        return Data(bytes)
    }

    // MARK: - CodeDirectory reading (verify)

    struct CodeDirectoryFacts {
        var blob: Data
        var identifier: String
        var hashOffset: Int
        var specialCount: Int
        var pageCount: Int
        var codeLimit: Int
        var hashSize: Int
        var hashType: Int
        var pageSize: Int

        func slotHash(_ slot: Int) -> Data? {
            if slot < 1 || slot > specialCount { return nil }
            let start: Int = hashOffset - slot * hashSize
            if start < 0 || start + hashSize > blob.count { return nil }
            return blob.subdata(in: start..<(start + hashSize))
        }

        func pageHash(_ page: Int) -> Data {
            let start: Int = hashOffset + page * hashSize
            return blob.subdata(in: start..<(start + hashSize))
        }

        func hash(_ data: Data) -> Data {
            let digest: Data = hashType == 1
                ? Data(Insecure.SHA1.hash(data: data))
                : CryptoHelpers.sha256(data)
            return digest.prefix(hashSize)
        }
    }

    static func codeDirectoryFacts(inSuperBlob superBlob: Data)
        -> CodeDirectoryFacts? {
        guard let entry: (slot: Int, blob: Data) =
                MachOSign.superBlobBlobs(superBlob).first(
                    where: { $0.slot == MachOSign.slotCodeDirectory })
        else { return nil }
        let cd: Data = entry.blob
        guard cd.count >= 44, MachOSign.be32(cd, 0) == 0xfade_0c02
        else { return nil }
        let hashOffset: Int = Int(MachOSign.be32(cd, 16))
        let identOffset: Int = Int(MachOSign.be32(cd, 20))
        let specialCount: Int = Int(MachOSign.be32(cd, 24))
        let pageCount: Int = Int(MachOSign.be32(cd, 28))
        let codeLimit: Int = Int(MachOSign.be32(cd, 32))
        let hashSize: Int = Int(cd[cd.startIndex + 36])
        let hashType: Int = Int(cd[cd.startIndex + 37])
        let pageShift: Int = Int(cd[cd.startIndex + 39])
        guard hashSize == 20 || hashSize == 32,
              pageShift >= 0, pageShift <= 20,
              hashOffset >= specialCount * hashSize,
              hashOffset + pageCount * hashSize <= cd.count,
              identOffset > 0, identOffset < cd.count
        else { return nil }
        var identifierBytes: [UInt8] = []
        var at: Int = identOffset
        while at < cd.count, cd[cd.startIndex + at] != 0 {
            identifierBytes.append(cd[cd.startIndex + at])
            at += 1
        }
        return CodeDirectoryFacts(
            blob: cd,
            identifier: String(decoding: identifierBytes, as: UTF8.self),
            hashOffset: hashOffset, specialCount: specialCount,
            pageCount: pageCount, codeLimit: codeLimit,
            hashSize: hashSize, hashType: hashType,
            pageSize: 1 << pageShift)
    }
}

// MARK: - Bundle model

struct IPABundle {
    var dir: String
    var kind: BundleKind
    var id: String
    var name: String
    var version: String
    var executable: String
    var info: [String: Any]

    var depth: Int { dir.split(separator: "/").count - 1 }
}

func ipaBundleKind(_ component: String) -> BundleKind? {
    if component.hasSuffix(".app") { return .app }
    if component.hasSuffix(".appex") { return .appExtension }
    if component.hasSuffix(".framework") { return .framework }
    return nil
}

/// The bundles among `names`, given a way to read an Info.plist and to
/// test a file's existence. Sorted by directory.
func ipaDiscoverBundles(names: [String],
                        infoPlist: (String) -> Data?,
                        fileExists: (String) -> Bool) throws -> [IPABundle] {
    var dirs: [String] = []
    for path in names {
        let parts: [String] = path.split(separator: "/").map(String.init)
        var i: Int = 1
        while i < parts.count {
            if ipaBundleKind(parts[i - 1]) != nil {
                let prefix: String = parts[0..<i].joined(separator: "/")
                if !dirs.contains(prefix) {
                    dirs.append(prefix)
                }
            }
            i += 1
        }
    }
    var out: [IPABundle] = []
    for dir in dirs.sorted() {
        guard let data: Data = infoPlist(dir + "/Info.plist"),
              let info: [String: Any] = Plist.parse(data),
              let kind: BundleKind = ipaBundleKind(
                  dir.split(separator: "/").last.map(String.init) ?? "")
        else { continue }
        func text(_ key: String) -> String {
            Plist.optString(info, key) ?? ""
        }
        let executable: String = text("CFBundleExecutable")
        if executable.isEmpty || !fileExists(dir + "/" + executable) {
            continue
        }
        let name: String = [text("CFBundleDisplayName"),
                            text("CFBundleName"), executable]
            .first(where: { !$0.isEmpty }) ?? executable
        out.append(IPABundle(dir: dir, kind: kind,
                             id: text("CFBundleIdentifier"), name: name,
                             version: text("CFBundleShortVersionString"),
                             executable: executable, info: info))
    }
    if !out.contains(where: {
        $0.kind == .app && $0.dir.hasPrefix("Payload/") && $0.depth == 1
    }) {
        throw BundleSignError("no app found in Payload/")
    }
    return out
}

// MARK: - ZIP reading (central directory, ZIP64 aware)

struct IPAZipEntryInfo {
    var raw: ZipRawEntry
    var localOffset: Int
}

enum IPAZipArchive {
    static func parse(_ data: Data) throws -> [IPAZipEntryInfo] {
        func u16(_ offset: Int) throws -> Int {
            guard offset >= 0, offset + 2 <= data.count else {
                throw BundleSignError("This file is not an IPA.")
            }
            let base: Int = data.startIndex + offset
            return Int(data[base]) | Int(data[base + 1]) << 8
        }
        func u32(_ offset: Int) throws -> UInt32 {
            guard offset >= 0, offset + 4 <= data.count else {
                throw BundleSignError("This file is not an IPA.")
            }
            return MachOSign.le32(data, offset)
        }
        func u64(_ offset: Int) throws -> Int {
            guard offset >= 0, offset + 8 <= data.count else {
                throw BundleSignError("This file is not an IPA.")
            }
            let value: UInt64 = MachOSign.le64(data, offset)
            if value > UInt64(Int.max) {
                throw BundleSignError("the IPA is too big to read")
            }
            return Int(value)
        }
        guard data.count >= 22 else {
            throw BundleSignError("This file is not an IPA.")
        }
        // The end-of-central-directory record, comment included.
        var eocd: Int = -1
        let searchStart: Int = max(0, data.count - 22 - 65_535)
        var i: Int = data.count - 22
        while i >= searchStart {
            if (try? u32(i)) == 0x0605_4b50,
               i + 22 + ((try? u16(i + 20)) ?? -1) == data.count {
                eocd = i
                break
            }
            i -= 1
        }
        guard eocd >= 0 else {
            throw BundleSignError("This file is not an IPA.")
        }
        var count: Int = try u16(eocd + 10)
        var centralOffset: Int = Int(try u32(eocd + 16))
        if count == 0xffff || centralOffset == 0xffff_ffff {
            // ZIP64: locator right before the end record.
            let locator: Int = eocd - 20
            guard locator >= 0, try u32(locator) == 0x0706_4b50 else {
                throw BundleSignError("This file is not an IPA.")
            }
            let end64: Int = try u64(locator + 8)
            guard try u32(end64) == 0x0606_4b50 else {
                throw BundleSignError("This file is not an IPA.")
            }
            count = try u64(end64 + 40)
            centralOffset = try u64(end64 + 48)
        }
        var entries: [IPAZipEntryInfo] = []
        var position: Int = centralOffset
        var index: Int = 0
        while index < count {
            guard try u32(position) == 0x0201_4b50 else {
                throw BundleSignError("the IPA cannot be read: "
                    + "bad central directory")
            }
            let versionNeeded: UInt16 = UInt16(try u16(position + 6))
            let flags: UInt16 = UInt16(try u16(position + 8))
            let method: UInt16 = UInt16(try u16(position + 10))
            let dosTime: UInt16 = UInt16(try u16(position + 12))
            let dosDate: UInt16 = UInt16(try u16(position + 14))
            let crc: UInt32 = try u32(position + 16)
            var compressed: Int = Int(try u32(position + 20))
            var uncompressed: Int = Int(try u32(position + 24))
            let nameLength: Int = try u16(position + 28)
            let extraLength: Int = try u16(position + 30)
            let commentLength: Int = try u16(position + 32)
            let external: UInt32 = try u32(position + 38)
            var localOffset: Int = Int(try u32(position + 42))
            let nameStart: Int = position + 46
            guard nameStart + nameLength + extraLength + commentLength
                    <= data.count else {
                throw BundleSignError("the IPA cannot be read: truncated")
            }
            let name: String = String(
                decoding: data.subdata(
                    in: nameStart..<(nameStart + nameLength)), as: UTF8.self)
            // ZIP64 extra field: the fields that are 0xFFFFFFFF in the
            // header, in uncompressed / compressed / offset order.
            var extraAt: Int = nameStart + nameLength
            let extraEnd: Int = extraAt + extraLength
            while extraAt + 4 <= extraEnd {
                let fieldID: Int = try u16(extraAt)
                let fieldSize: Int = try u16(extraAt + 2)
                let fieldStart: Int = extraAt + 4
                if fieldID == 1 {
                    var at: Int = fieldStart
                    if uncompressed == 0xffff_ffff {
                        uncompressed = try u64(at)
                        at += 8
                    }
                    if compressed == 0xffff_ffff {
                        compressed = try u64(at)
                        at += 8
                    }
                    if localOffset == 0xffff_ffff {
                        localOffset = try u64(at)
                    }
                }
                extraAt = fieldStart + fieldSize
            }
            entries.append(IPAZipEntryInfo(
                raw: ZipRawEntry(
                    name: name, flags: flags, method: method,
                    dosTime: dosTime, dosDate: dosDate, crc: crc,
                    compressedSize: compressed,
                    uncompressedSize: uncompressed,
                    externalAttributes: external,
                    versionNeeded: versionNeeded),
                localOffset: localOffset))
            position = nameStart + nameLength + extraLength + commentLength
            index += 1
        }
        return entries
    }

    /// An entry's still-compressed bytes (a slice of the archive).
    static func compressedData(_ data: Data, entry: IPAZipEntryInfo) throws
        -> Data {
        let position: Int = entry.localOffset
        guard position >= 0, position + 30 <= data.count,
              MachOSign.le32(data, position) == 0x0403_4b50
        else {
            throw BundleSignError(
                "bad local header for \(entry.raw.name)")
        }
        let base: Int = data.startIndex + position
        let nameLength: Int = Int(data[base + 26])
            | Int(data[base + 27]) << 8
        let extraLength: Int = Int(data[base + 28])
            | Int(data[base + 29]) << 8
        let start: Int = position + 30 + nameLength + extraLength
        let end: Int = start + entry.raw.compressedSize
        guard start >= 0, end <= data.count else {
            throw BundleSignError("\(entry.raw.name) ends early in the archive")
        }
        return data[start..<end]
    }

    /// An entry's decompressed bytes, CRC checked.
    static func decompress(_ data: Data, entry: IPAZipEntryInfo) throws
        -> Data {
        if entry.raw.flags & 1 != 0 {
            throw BundleSignError("\(entry.raw.name) is encrypted")
        }
        let compressed: Data = try compressedData(data, entry: entry)
        let plain: Data
        switch entry.raw.method {
        case 0:
            plain = Data(compressed)
        case 8:
            plain = try inflate(compressed,
                                expectedSize: entry.raw.uncompressedSize,
                                name: entry.raw.name)
        default:
            throw BundleSignError(
                "unsupported ZIP compression method \(entry.raw.method) "
                + "for \(entry.raw.name)")
        }
        if plain.count != entry.raw.uncompressedSize {
            throw BundleSignError("\(entry.raw.name) ends early in the archive")
        }
        if ZipWriter.crc32(plain) != entry.raw.crc {
            throw BundleSignError(
                "\(entry.raw.name): CRC mismatch (corrupt IPA)")
        }
        return plain
    }

    /// Raw DEFLATE (ZIP method 8), as in ZipReader.
    private static func inflate(_ compressed: Data, expectedSize: Int,
                                name: String) throws -> Data {
        if expectedSize == 0 { return Data() }
        var destination: [UInt8] = [UInt8](repeating: 0, count: expectedSize)
        let sourceCount: Int = compressed.count
        let written: Int = compressed.withUnsafeBytes {
            (source: UnsafeRawBufferPointer) -> Int in
            guard let sourceBase: UnsafeRawPointer = source.baseAddress
            else { return 0 }
            return destination.withUnsafeMutableBufferPointer {
                (buffer: inout UnsafeMutableBufferPointer<UInt8>) -> Int in
                guard let destinationBase:
                        UnsafeMutablePointer<UInt8> = buffer.baseAddress
                else { return 0 }
                return compression_decode_buffer(
                    destinationBase, buffer.count,
                    sourceBase.assumingMemoryBound(to: UInt8.self),
                    sourceCount, nil, COMPRESSION_ZLIB)
            }
        }
        guard written == expectedSize else {
            throw BundleSignError("could not decompress \(name)")
        }
        return Data(destination)
    }
}

/// An IPA read only where needed: the archive bytes plus its central
/// directory, entries decompressed on demand.
struct IPALightArchive {
    let data: Data
    let entries: [String: IPAZipEntryInfo]
    let names: [String]

    init(url: URL) throws {
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw BundleSignError("This file is not an IPA.")
        }
        var map: [String: IPAZipEntryInfo] = [:]
        var order: [String] = []
        for entry in try IPAZipArchive.parse(data) {
            if entry.raw.name.hasSuffix("/") { continue }
            if map[entry.raw.name] == nil {
                order.append(entry.raw.name)
            }
            map[entry.raw.name] = entry
        }
        entries = map
        names = order
    }

    func data(named name: String) throws -> Data? {
        guard let entry: IPAZipEntryInfo = entries[name] else { return nil }
        return try IPAZipArchive.decompress(data, entry: entry)
    }

    func bundles() throws -> [IPABundle] {
        try ipaDiscoverBundles(
            names: names,
            infoPlist: { name in
                do {
                    return try data(named: name)
                } catch {
                    return nil
                }
            },
            fileExists: { entries[$0] != nil })
    }
}

// MARK: - Working copy

/// One file of the IPA being signed. `data`: the bytes signing needs
/// (empty for a file only hashed); `raw`: its entry in the original
/// while unchanged (copied over as it was); `digests`: (SHA-1, SHA-256)
/// once known; `written`: in the signed IPA already, with `signature`.
final class IPABundleEntry {
    var data: Data
    var mode: UInt32
    var symlink: Bool
    var raw: IPAZipEntryInfo?
    var storedDigests: (sha1: Data, sha256: Data)?
    var written: Bool = false
    var signature: Data = Data()

    init(data: Data, mode: UInt32, symlink: Bool = false,
         raw: IPAZipEntryInfo? = nil,
         digests: (sha1: Data, sha256: Data)? = nil) {
        self.data = data
        self.mode = mode
        self.symlink = symlink
        self.raw = raw
        self.storedDigests = digests
    }

    func digests() -> (sha1: Data, sha256: Data) {
        if let stored: (sha1: Data, sha256: Data) = storedDigests {
            return stored
        }
        let computed: (sha1: Data, sha256: Data) = (
            Data(Insecure.SHA1.hash(data: data)),
            CryptoHelpers.sha256(data))
        storedDigests = computed
        return computed
    }
}

/// The IPA being signed, in memory as far as signing needs it. The
/// source file's bytes are kept for copying unchanged entries raw.
final class IPAWorkingCopy {
    let sourceData: Data
    var files: [String: IPABundleEntry] = [:]
    var order: [String] = []

    init(url: URL, progress: (String) -> Void) throws {
        do {
            sourceData = try Data(contentsOf: url)
        } catch {
            throw BundleSignError("This file is not an IPA.")
        }
        let entries: [IPAZipEntryInfo] = try IPAZipArchive.parse(sourceData)
        var read: Int = 0
        for entry in entries {
            let name: String = entry.raw.name
            if name.hasSuffix("/") { continue }
            if name.hasPrefix("/")
                || name.split(separator: "/").contains("..") {
                throw BundleSignError("unsafe path in IPA: \(name)")
            }
            if files[name] == nil {
                order.append(name)
            } else {
                NovaLog.log("sign: duplicate entry in IPA: \(name)")
            }
            files[name] = try readEntry(entry)
            read += 1
            if read % 1000 == 0 {
                progress("Reading \(url.lastPathComponent) "
                    + "(\(read) files)")
            }
        }
    }

    /// One entry of the archive: kept whole when signing needs its
    /// bytes, else only hashed.
    private func readEntry(_ entry: IPAZipEntryInfo) throws -> IPABundleEntry {
        let externalMode: UInt32 = entry.raw.externalAttributes >> 16
        let mode: UInt32 = externalMode != 0 ? externalMode : 0o644
        let symlink: Bool = mode & 0o170000 == 0o120000
        let plain: Data = try IPAZipArchive.decompress(sourceData,
                                                       entry: entry)
        let name: String = entry.raw.name
        if symlink || MachOSign.isMachO(plain)
            || name.hasSuffix(".plist") || name.hasSuffix(".mobileprovision") {
            return IPABundleEntry(data: plain, mode: mode, symlink: symlink,
                                  raw: entry)
        }
        let digests: (sha1: Data, sha256: Data) = (
            Data(Insecure.SHA1.hash(data: plain)),
            CryptoHelpers.sha256(plain))
        return IPABundleEntry(data: Data(), mode: mode, raw: entry,
                              digests: digests)
    }

    /// An entry's decompressed bytes from the original archive (for a
    /// file only its hash was kept of).
    func decompressed(_ entry: IPABundleEntry) throws -> Data {
        guard let raw: IPAZipEntryInfo = entry.raw else {
            return entry.data
        }
        return try IPAZipArchive.decompress(sourceData, entry: raw)
    }

    func bundles() throws -> [IPABundle] {
        try ipaDiscoverBundles(
            names: Array(files.keys),
            infoPlist: { files[$0]?.data },
            fileExists: { files[$0] != nil })
    }

    func mainApp() throws -> IPABundle {
        let found: [IPABundle] = try bundles()
        guard let main: IPABundle = found.first(where: {
            $0.kind == .app && $0.depth == 1
        }) else {
            throw BundleSignError("no app found in Payload/")
        }
        return main
    }

    /// Removes frameworks / libraries that hold only 32-bit code (no
    /// iPhone runs them any more). Returns what was removed.
    func dropUnsupported() -> [String] {
        var bad: [String] = []
        for path in files.keys.sorted() {
            guard let entry: IPABundleEntry = files[path],
                  !entry.data.isEmpty, !entry.symlink
            else { continue }
            let head: [UInt8] = [UInt8](entry.data.prefix(4))
            if head == [0xce, 0xfa, 0xed, 0xfe]
                || head == [0xfe, 0xed, 0xfa, 0xce] {
                bad.append(path)
            } else if head == [0xca, 0xfe, 0xba, 0xbe],
                      entry.data.count >= 8 {
                let count: Int = Int(MachOSign.be32(entry.data, 4))
                if count > 0, count <= 16,
                   entry.data.count >= 8 + 20 * count {
                    var hasKept: Bool = false
                    var i: Int = 0
                    while i < count {
                        if MachOSign.keepCPUs.contains(
                            MachOSign.be32(entry.data, 8 + 20 * i)) {
                            hasKept = true
                        }
                        i += 1
                    }
                    if !hasKept {
                        bad.append(path)
                    }
                }
            }
        }
        var gone: [String] = []
        for path in bad {
            let prefix: String
            if let range: Range<String.Index> =
                path.range(of: ".framework/") {
                prefix = String(path[..<range.upperBound])
            } else {
                prefix = path
            }
            if !gone.contains(prefix) {
                gone.append(prefix)
            }
        }
        if !gone.isEmpty {
            func dropped(_ path: String) -> Bool {
                gone.contains {
                    path == $0 || ($0.hasSuffix("/") && path.hasPrefix($0))
                }
            }
            files = files.filter { !dropped($0.key) }
            order = order.filter { !dropped($0) }
        }
        return gone
    }

    /// Removes app extensions (PlugIns/ and Extensions/) of the main
    /// app. Returns how many files went.
    func dropExtensions() throws -> Int {
        let app: IPABundle = try mainApp()
        let prefixes: [String] = [app.dir + "/PlugIns/",
                                  app.dir + "/Extensions/"]
        let before: Int = files.count
        files = files.filter { path, _ in
            !prefixes.contains(where: { path.hasPrefix($0) })
        }
        order = order.filter { path in
            !prefixes.contains(where: { path.hasPrefix($0) })
        }
        return before - files.count
    }

    func put(_ path: String, data: Data, mode: UInt32 = 0o644,
             hashed: Bool = false) {
        if files[path] == nil {
            order.append(path)
        }
        let entry: IPABundleEntry = IPABundleEntry(data: data, mode: mode)
        if hashed {
            _ = entry.digests()
        }
        files[path] = entry
    }

    func writeInfo(dir: String, info: [String: Any]) throws {
        let path: String = dir + "/Info.plist"
        let old: IPABundleEntry? = files[path]
        let binary: Bool = old?.data.prefix(8) == Data("bplist00".utf8)
        let data: Data
        do {
            data = try PropertyListSerialization.data(
                fromPropertyList: info,
                format: binary ? .binary : .xml, options: 0)
        } catch {
            throw BundleSignError(
                "the Info.plist of \(dir) cannot be written: \(error)")
        }
        put(path, data: data, mode: old?.mode ?? 0o644)
    }

    /// The CodeResources seal of a bundle: every file under it hashed,
    /// with the rules codesign writes.
    func codeResources(dir: String, executable: String) throws -> Data {
        let prefix: String = dir + "/"
        var files1: [String: Data] = [:]
        var files2: [String: Any] = [:]
        for path in files.keys.sorted() where path.hasPrefix(prefix) {
            guard let entry: IPABundleEntry = files[path] else { continue }
            let rel: String = String(path.dropFirst(prefix.count))
            if rel.hasPrefix("_CodeSignature/") || rel == executable {
                continue
            }
            let name: String = rel.split(separator: "/").last
                .map(String.init) ?? rel
            let omitBoth: Bool = name == ".DS_Store"
                || rel.hasSuffix(".lproj/locversion.plist")
            let omitV2: Bool = rel == "Info.plist" || rel == "PkgInfo"
            if entry.symlink {
                if !omitV2, !omitBoth {
                    files2[rel] = [
                        "symlink": String(decoding: entry.data, as: UTF8.self),
                    ] as [String: Any]
                }
                continue
            }
            if MachOSign.isMachO(entry.data), !entry.written {
                throw BundleSignError("\(path) is sealed before it is signed")
            }
            if entry.written, entry.storedDigests == nil {
                throw BundleSignError("\(path) is sealed before it is signed")
            }
            let digests: (sha1: Data, sha256: Data) = entry.digests()
            if !omitBoth {
                files1[rel] = digests.sha1
                if !omitV2 {
                    files2[rel] = ["hash2": digests.sha256] as [String: Any]
                }
            }
        }
        let rules: [String: Any] = [
            "^.*": true,
            "^.*\\.lproj/": ["optional": true, "weight": 1000.0]
                as [String: Any],
            "^.*\\.lproj/locversion.plist$": ["omit": true, "weight": 1100.0]
                as [String: Any],
            "^Base\\.lproj/": ["weight": 1010.0] as [String: Any],
            "^version.plist$": true,
        ]
        let rules2: [String: Any] = [
            ".*\\.dSYM($|/)": ["weight": 11.0] as [String: Any],
            "^(.*/)?\\.DS_Store$": ["omit": true, "weight": 2000.0]
                as [String: Any],
            "^.*": true,
            "^.*\\.lproj/": ["optional": true, "weight": 1000.0]
                as [String: Any],
            "^.*\\.lproj/locversion.plist$": ["omit": true, "weight": 1100.0]
                as [String: Any],
            "^Base\\.lproj/": ["weight": 1010.0] as [String: Any],
            "^Info\\.plist$": ["omit": true, "weight": 20.0]
                as [String: Any],
            "^PkgInfo$": ["omit": true, "weight": 20.0] as [String: Any],
            "^embedded\\.provisionprofile$": ["weight": 20.0]
                as [String: Any],
            "^version\\.plist$": ["weight": 20.0] as [String: Any],
        ]
        return try SortedPlistXML.data([
            "files": files1, "files2": files2,
            "rules": rules, "rules2": rules2,
        ] as [String: Any])
    }

    /// Signs the Mach-O at `path` and writes it into the signed IPA.
    /// `sealed`: a parent bundle seals it, so its digests are kept.
    func signEntry(writer: ZipWriter, path: String,
                   target: MachOSignTarget, identity: SigningIdentity,
                   sealed: Bool) throws {
        guard let entry: IPABundleEntry = files[path] else {
            throw BundleSignError("\(path): missing")
        }
        if entry.written {
            throw BundleSignError("signed twice")
        }
        let result: MachOSign.MachOSignResult =
            try MachOSign.signMachOWithSuperBlob(
                entry.data, target: target, identity: identity)
        try writer.add(name: path, data: result.data, mode: entry.mode)
        entry.raw = nil
        entry.written = true
        entry.signature = result.superBlob
        if sealed {
            entry.storedDigests = (
                Data(Insecure.SHA1.hash(data: result.data)),
                CryptoHelpers.sha256(result.data))
        }
        entry.data = Data()
    }

    /// Ends the signed IPA: every entry not in it yet, in the
    /// archive's order. Unchanged entries are copied over compressed
    /// as they were, new ones deflated.
    func writeRemaining(writer: ZipWriter) throws {
        for path in order {
            guard let entry: IPABundleEntry = files[path],
                  !entry.written
            else { continue }
            if let raw: IPAZipEntryInfo = entry.raw {
                let compressed: Data = try IPAZipArchive.compressedData(
                    sourceData, entry: raw)
                try writer.copyRaw(entry: raw.raw, compressedData: compressed)
            } else if entry.symlink {
                try writer.symlink(
                    name: path,
                    target: String(decoding: entry.data, as: UTF8.self))
            } else {
                try writer.add(name: path, data: entry.data, mode: entry.mode)
            }
        }
    }
}
