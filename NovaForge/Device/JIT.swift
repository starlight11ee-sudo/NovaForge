import Foundation

/// JIT for apps signed with get-task-allow (every app NovaForge
/// installs), the way StikDebug does it over the same pairing and
/// tunnel:
///
/// 1. The Developer Disk Image: on iOS 26.4+ a cryptex, installed
///    through cryptexd (`com.apple.security.cryptexd.remote`) with a
///    Cryptex1 ticket Apple's TSS signs for this device. The files
///    come from doronz88/DeveloperDiskImage, as StikDebug downloads
///    them, and are kept in Application Support/ddi.
/// 2. The app is launched (stopped, when it asks for JIT itself)
///    through CoreDevice's app service.
/// 3. debugserver (`com.apple.internal.dt.remote.debugproxy`, there
///    once the image is installed) attaches. Apps that ask for JIT
///    pages the iOS 26 way (`brk #0xf00d`, StikDebug's universal.js,
///    or the older `brk #0x69`, legacy.js) are served on a thread
///    until they detach; any other app is detached at once, which is
///    all JIT needed before iOS 26.
///
/// Port of the Python device/jit.py. Blocking socket IO throughout:
/// call on the device session's queue, never the main thread. The
/// serve loop runs on its own thread and holds the silent-audio
/// keep-alive so requests are answered while NovaForge is in the
/// background; if the tunnel dies anyway, the app runs on with what
/// it was given and the log says so.
struct JITError: Error, LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

enum JITScript {
    case detach, universal, legacy
    var label: String {
        switch self {
        case .detach: return "Detach"
        case .universal: return "Universal"
        case .legacy: return "Legacy"
        }
    }
}

enum JIT {
    private static let ddiBase =
        "https://raw.githubusercontent.com/doronz88/DeveloperDiskImage"
        + "/main/PersonalizedImages/Xcode_iOS_DDI_Cryptex"
    private static let tssURL = "http://gs.apple.com/TSS/controller?action=2"
    private static let cryptexd = "com.apple.security.cryptexd.remote"
    private static let appService = "com.apple.coredevice.appservice"
    private static let debugProxy = "com.apple.internal.dt.remote.debugproxy"
    private static let ddiIdentifier = "com.apple.MobileAsset.DDI"
    /// The four payloads a cryptex install pushes besides the ticket.
    private static let payloads = [
        "Cryptex1,GenericDmg", "Cryptex1,GenericTrustCache",
        "Cryptex1,CryptexInfoPlist", "Cryptex1,GenericVolume",
    ]
    /// Apps StikDebug serves with universal.js (they ask for JIT
    /// through brk; StikDebug's supported-apps list).
    private static let universalApps = [
        "Amethyst", "Andarium", "MeloNX", "XeniOS", "MeloCafe",
        "Manic EMU", "DukeX", "TachyonU", "touchHLE", "HyperHLE",
        "Applesauce", "RPCS3", "AetherPS4", "Husk", "Utsuro", "Henge",
    ]
    /// Apps StikDebug serves with legacy.js (one `brk #0x69` request).
    private static let legacyApps = [
        "UTM", "DolphiniOS", "Flycast", "ARMSX2 iOS",
    ]
    /// LiveContainer runs its apps in its own process: an emulator
    /// inside it asks for JIT through LiveContainer's, which is
    /// served with universal.js.
    private static let servedHosts = ["com.kdt.livecontainer"]

    private static func plain(_ name: String) -> String {
        name.folding(options: [.diacriticInsensitive, .caseInsensitive],
                     locale: nil)
            .trimmingCharacters(in: .whitespaces)
    }

    /// Other known emulator / JIT apps. In Auto they are
    /// served with universal.js (it also answers the legacy
    /// brk and the detach request), so an emulator never
    /// shows Detach; Detach stays available as an override
    /// and for normal apps.
    private static let detachApps = [
        "PojavLauncher", "PPSSPP", "RetroArch", "Delta",
        "Provenance", "Folium", "Ignited", "Citra", "Lime3DS",
        "ScummVM", "iDOS", "Play!", "UTM SE", "Dolphin",
        "LiveContainer", "Amethyst-iOS", "AngelAuraMC",
    ]
    /// Known JIT/emulator bundle IDs (team suffix stripped
    /// before matching, so a re-signed copy still matches).
    private static let knownBundleIDs = [
        "net.kdt.pojavlauncher", "com.kdt.livecontainer",
        "org.ppsspp.ppsspp", "com.libretro.retroarch",
        "com.rileytestut.delta", "org.provenance-emu.provenance",
        "com.utmdapp.utm", "org.dolphin-emu.dolphin",
        "com.citra-emu.citra", "io.github.lime3ds",
        "org.scummvm.scummvm", "com.flycast.flycast",
    ]

    /// Bundle ID without the team suffix NovaForge appends
    /// when signing (a 10-character team ID component).
    static func baseBundleID(_ bundleID: String) -> String {
        let parts = bundleID.split(separator: ".").map(String.init)
        guard parts.count > 2, let last = parts.last,
              last.count == 10,
              last.allSatisfy({ $0.isLetter || $0.isNumber }),
              last.contains(where: { $0.isNumber })
        else { return bundleID }
        return parts.dropLast().joined(separator: ".")
    }

    /// True for known emulator / JIT apps only: the universal
    /// and legacy lists, the detach emulators, the served
    /// host, or a known bundle ID. Normal apps return false.
    static func isKnownJITApp(name: String,
                              bundleID: String = "") -> Bool {
        let base = baseBundleID(bundleID).lowercased()
        if knownBundleIDs.contains(where: {
            base == $0 || base.hasPrefix($0 + ".")
        }) { return true }
        if servedHosts.contains(where: { base.hasPrefix($0) }) {
            return true
        }
        let all = universalApps + legacyApps + detachApps
        return all.contains(where: { plain($0) == plain(name) })
    }

    static func scriptFor(name: String, bundleID: String = "") -> JITScript {
        let base = baseBundleID(bundleID).lowercased()
        if servedHosts.contains(where: { base.hasPrefix($0) }) {
            return .universal
        }
        if universalApps.contains(where: { plain($0) == plain(name) }) {
            return .universal
        }
        if legacyApps.contains(where: { plain($0) == plain(name) }) {
            return .legacy
        }
        // Known emulators (PojavLauncher, PPSSPP, RetroArch…)
        // are Universal in Auto, never Detach.
        if detachApps.contains(where: { plain($0) == plain(name) })
            || knownBundleIDs.contains(where: {
                base == $0 || base.hasPrefix($0 + ".")
            }) {
            return .universal
        }
        return .detach
    }

    // MARK: - cryptexd

    /// One cryptexd routine on its own connection (the daemon
    /// serves one each). Returns the reply's argv.
    private static func cryptexd(
        _ session: DeviceSession, routine: String,
        argv: RemoteXPCValue,
        files: [(UInt64, Data)] = []) throws -> RemoteXPCValue? {
        let conn = try session.openService([cryptexd])
        defer { conn.close() }
        let x = try RemoteXPCConnection.connect(conn: conn)
        try x.send(.dictionary([("routine", .string(routine)),
                                ("argv", argv)]),
                   wantingReply: true)
        for (id, data) in files {
            try x.sendFile(transferID: id, data: data)
        }
        let reply = try x.recv()
        guard reply.dictionaryPairs != nil else {
            throw JITError("cryptexd answered without a dictionary")
        }
        if let err = reply["cferr"], err.dictionaryPairs != nil {
            let text = err["cferr_userinfo"]?["NSLocalizedDescription"]?
                .stringValue ?? "error"
            throw JITError("cryptexd \(routine): \(text)")
        }
        if let code = reply["error"]?.int64Value, code != 0 {
            throw JITError("cryptexd \(routine) failed (errno \(code))")
        }
        return reply["argv"]
    }

    static func ddiInstalled(_ session: DeviceSession) throws -> Bool {
        let argv = try cryptexd(session, routine: "copy-installed",
                                argv: .dictionary([]))
        guard case .array(let listed)? =
                argv?["remote-cryptex-array"] else { return false }
        return listed.contains {
            $0["remote-cryptex-identifier"]?.stringValue == ddiIdentifier
        }
    }

    /// The build identity whose variant is the developer disk
    /// image cryptex.
    private static func cryptexIdentity(
        _ manifest: [String: Any]) throws -> [String: Any] {
        for case let identity as [String: Any]
            in (manifest["BuildIdentities"] as? [Any]) ?? [] {
            let info = identity["Info"] as? [String: Any]
            if let variant = info?["Variant"] as? String,
               variant.hasSuffix("Developer Disk Image Cryptex") {
                return identity
            }
        }
        throw JITError(
            "the disk image's BuildManifest has no cryptex identity")
    }

    private static func payloadName(
        _ identity: [String: Any], _ key: String) -> String? {
        let manifest = identity["Manifest"] as? [String: Any]
        let entry = manifest?[key] as? [String: Any]
        let info = entry?["Info"] as? [String: Any]
        return info?["Path"] as? String
    }

    /// A manifest number: an integer, or a decimal/hex string.
    private static func number(
        _ identity: [String: Any], _ key: String) throws -> Int64 {
        switch identity[key] {
        case let value as Int:
            if value < 0 { throw JITError("\(key) is negative") }
            return Int64(value)
        case let value as Int64:
            if value < 0 { throw JITError("\(key) is negative") }
            return value
        case let text as String:
            if text.hasPrefix("0x"),
               let value = Int64(text.dropFirst(2), radix: 16) {
                return value
            }
            if let value = Int64(text) { return value }
            throw JITError("\(key): \(text)")
        default:
            throw JITError("the cryptex identity has no \(key)")
        }
    }

    private static var ddiDir: URL {
        let dir = NovaForgePaths.home
            .appendingPathComponent("ddi", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// A disk image file, downloaded once and kept in ddi/.
    private static func fetch(_ name: String) throws -> Data {
        let path = ddiDir.appendingPathComponent(name)
        if let data = try? Data(contentsOf: path), !data.isEmpty {
            return data
        }
        guard let url = URL(string: "\(ddiBase)/\(name)") else {
            throw JITError("bad disk image URL for \(name)")
        }
        let data = try http(url, timeout: 900)
        let tmp = path.appendingPathExtension("part")
        try data.write(to: tmp, options: [.atomic])
        try? FileManager.default.removeItem(at: path)
        try FileManager.default.moveItem(at: tmp, to: path)
        return data
    }

    private static func manifest() throws -> [String: Any] {
        let data = try fetch("BuildManifest.plist")
        guard let dict = (try? PropertyListSerialization.propertyList(
            from: data, options: [], format: nil)) as? [String: Any]
        else {
            throw JITError("the disk image manifest is not a plist")
        }
        return dict
    }

    /// Synchronous HTTP for the blocking JIT flow (DDI download,
    /// TSS ticket). Throws JITError with the HTTP status.
    private static func http(
        _ url: URL, method: String = "GET", headers: [String: String] = [:],
        body: Data? = nil, timeout: TimeInterval) throws -> Data {
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.httpMethod = method
        request.httpBody = body
        for (key, value) in headers {
            request.setValue(value, forHTTPHeaderField: key)
        }
        var result: Result<Data, Error>?
        let done = DispatchSemaphore(value: 0)
        URLSession.shared.dataTask(with: request) { data, response, error in
            if let error {
                result = .failure(JITError(
                    "download failed: \(error.localizedDescription)"))
            } else if let http = response as? HTTPURLResponse,
                      !(200...299).contains(http.statusCode) {
                result = .failure(JITError(
                    "download failed: HTTP \(http.statusCode)"))
            } else {
                result = .success(data ?? Data())
            }
            done.signal()
        }.resume()
        if done.wait(timeout: .now() + timeout + 30) == .timedOut {
            throw JITError("download timed out")
        }
        return try result!.get()
    }

    /// Apple's Cryptex1 ticket for this device and nonce (TSS).
    private static func cryptexTicket(
        identity: [String: Any], chip: RemoteXPCValue,
        nonce: Data) throws -> Data {
        var req: [String: Any] = [
            "@HostPlatformInfo": "mac",
            "@VersionInfo": "libauthinstall-1033.0.2",
            "@UUID": UUID().uuidString.uppercased(),
            "@Cryptex1,Ticket": true,
            "Cryptex1,ChipID": try number(identity, "Cryptex1,ChipID"),
            "Cryptex1,ProductClass":
                try number(identity, "Cryptex1,ProductClass"),
        ]
        for key in ["Cryptex1,Type", "Cryptex1,SubType",
                    "Cryptex1,UseProductClass", "Cryptex1,NonceDomain",
                    "Cryptex1,Version",
                    "Cryptex1,PreauthorizationVersion"] {
            guard let value = identity[key] else {
                throw JITError("the cryptex identity has no \(key)")
            }
            req[key] = value
        }
        req["Cryptex1,Nonce"] = nonce
        guard let production = chip["img4_chip_cpro"]?.boolValue
                ?? chip["img4_chip_cpro"]?.int64Value.map({ $0 != 0 })
        else {
            throw JITError(
                "the device did not say whether it is a production device")
        }
        req["Cryptex1,ProductionMode"] = production
        func field(_ key: String) throws -> UInt64 {
            guard let value = chip[key]?.uint64Raw else {
                throw JITError("the device sent no \(key)")
            }
            return value
        }
        var udid = Data()
        for value in [try field("img4_chip_chip"),
                      try field("img4_chip_ecid")] {
            for shift in stride(from: 56, through: 0, by: -8) {
                udid.append(UInt8((value >> UInt64(shift)) & 0xFF))
            }
        }
        req["Cryptex1,UDID"] = udid
        req["Cryptex1,UniqueTagList"] = Data()
        let entries = (identity["Manifest"] as? [String: Any]) ?? [:]
        for (key, raw) in entries where key.hasPrefix("Cryptex1,") {
            guard let entry = raw as? [String: Any],
                  let info = entry["Info"] as? [String: Any],
                  (info["Personalize"] as? Bool) == true,
                  let digest = entry["Digest"] else { continue }
            req[key] = ["Digest": digest]
        }
        let body = try PropertyListSerialization.data(
            fromPropertyList: req, format: .xml, options: 0)
        guard let url = URL(string: tssURL) else {
            throw JITError("bad TSS URL")
        }
        let data: Data
        do {
            data = try http(url, method: "POST", headers: [
                "Cache-Control": "no-cache",
                "Content-type": "text/xml; charset=\"utf-8\"",
                "User-Agent": "InetURL/1.0",
            ], body: body, timeout: 60)
        } catch {
            throw JITError(
                "Apple's signing server: \(errorText(error))")
        }
        let text = String(decoding: data, as: UTF8.self)
        guard let split = text.range(of: "REQUEST_STRING=") else {
            let head = text.components(
                separatedBy: "&REQUEST_STRING=").first ?? text
            throw JITError(
                "Apple's signing server refused the disk image ("
                + String(head.prefix(200)) + ")")
        }
        let plistText = String(text[split.upperBound...])
        guard let reply = (try? PropertyListSerialization.propertyList(
            from: Data(plistText.utf8), options: [],
            format: nil)) as? [String: Any],
              let ticket = (reply["Cryptex1,Ticket"] as? Data)
                ?? (reply["ApImg4Ticket"] as? Data)
        else {
            throw JITError("Apple's answer has no Cryptex1 ticket")
        }
        return ticket
    }

    /// A plist value as a RemoteXPC value (manifest identity fields
    /// are copied into the cryptexd install properties as-is).
    private static func xpcValue(_ value: Any) -> RemoteXPCValue {
        switch value {
        case let bool as Bool: return .bool(bool)
        case let int as Int:
            return int >= 0 ? .uint64(UInt64(int)) : .int64(Int64(int))
        case let int as Int64:
            return int >= 0 ? .uint64(UInt64(int)) : .int64(int)
        case let double as Double: return .double(double)
        case let string as String: return .string(string)
        case let data as Data: return .data(data)
        case let array as [Any]: return .array(array.map(xpcValue))
        case let dict as [String: Any]:
            return .dictionary(dict.keys.sorted().map {
                ($0, xpcValue(dict[$0]!))
            })
        default: return .string("\(value)")
        }
    }

    /// Installs the developer disk image unless it already is.
    /// True when it was installed now (the RSD service list then
    /// needs a fresh session).
    static func ensureDDI(
        _ session: DeviceSession,
        progress: (String) -> Void) throws -> Bool {
        if try ddiInstalled(session) { return false }
        progress("Downloading the developer disk image")
        let identity = try cryptexIdentity(try manifest())
        var files: [Data] = []
        for key in payloads {
            guard let name = payloadName(identity, key) else {
                throw JITError("the manifest names no file for \(key)")
            }
            files.append(try fetch(name))
        }
        progress("Asking Apple to sign the disk image for this device")
        guard let chip = try cryptexd(
            session, routine: "read-personalization-id",
            argv: .dictionary([])),
              chip.dictionaryPairs != nil else {
            throw JITError(
                "cryptexd sent no personalization identifiers")
        }
        let domain = try number(identity, "Cryptex1,NonceDomain")
        let blob: Data
        if case .data(let data)? = try cryptexd(
            session, routine: "get-nonce",
            argv: .dictionary([
                ("nonce-domain-handle", .uint64(UInt64(domain)))]))?["nonce"] {
            blob = data
        } else {
            throw JITError("cryptexd sent a malformed nonce")
        }
        // A 2-byte lead, the nonce, then its length as LE u32.
        guard blob.count >= 6 else {
            throw JITError("cryptexd sent a malformed nonce")
        }
        let tail = [UInt8](blob.suffix(4))
        let n = Int(tail[0]) | Int(tail[1]) << 8
            | Int(tail[2]) << 16 | Int(tail[3]) << 24
        guard n >= 0, 2 + n <= blob.count else {
            throw JITError("cryptexd sent a malformed nonce")
        }
        let nonce = blob.subdata(in: 2..<(2 + n))
        let ticket = try cryptexTicket(identity: identity, chip: chip,
                                       nonce: nonce)
        progress("Installing the developer disk image")
        func need(_ key: String) throws -> Any {
            guard let value = identity[key] else {
                throw JITError("the cryptex identity has no \(key)")
            }
            return value
        }
        let properties: RemoteXPCValue = .dictionary([
            ("Cryptex1,UseProductClass",
             xpcValue(try need("Cryptex1,UseProductClass"))),
            ("MountedCryptex", .bool(false)),
            ("Cryptex1,SubType",
             .uint64(UInt64(try number(identity, "Cryptex1,SubType")))),
            ("Cryptex1,NonceDomain", .uint64(UInt64(domain))),
            ("Cryptex1,Version",
             xpcValue(try need("Cryptex1,Version"))),
            ("Cryptex1,PreauthVersion",
             xpcValue(try need("Cryptex1,PreauthorizationVersion"))),
        ])
        // image, trustcache, ticket, info, volume hash: ids 1-5.
        let ordered = [files[0], files[1], ticket, files[2], files[3]]
        var argv: [(String, RemoteXPCValue)] = [
            ("auth", .uint64(0)),
            ("client-version", .uint64(3)),
            ("cryptex1-properties", properties),
            ("image-type-index", .int64(10)),
            ("nonce-persistence", .uint64(1)),
            ("persistence", .uint64(2)),
        ]
        for (index, key) in ["image", "trustcache", "im4m", "info",
                             "volumehash"].enumerated() {
            argv.append((key, .fileTransfer(
                id: UInt64(index + 1),
                size: UInt64(ordered[index].count))))
        }
        _ = try cryptexd(
            session, routine: "install", argv: .dictionary(argv),
            files: ordered.enumerated().map {
                (UInt64($0.offset + 1), $0.element)
            })
        Diagnostics.logDevice("jit: developer disk image installed")
        return true
    }

    // MARK: - App service

    /// Launches the app, stopped at its first instruction when
    /// `stopped` (apps served through brk must not run before the
    /// debugger is there); returns its pid.
    private static func launch(
        _ session: DeviceSession, bundleID: String,
        stopped: Bool) throws -> Int64 {
        let conn = try session.openService([appService])
        defer { conn.close() }
        let x = try RemoteXPCConnection.connect(conn: conn)
        let version: RemoteXPCValue = .dictionary([
            ("originalComponentsCount", .int64(2)),
            ("components", .array([.uint64(629), .uint64(3)])),
            ("stringValue", .string("629.3")),
        ])
        let emptyPlist = (try? PropertyListSerialization.data(
            fromPropertyList: [String: Any](), format: .xml,
            options: 0)) ?? Data()
        let request: RemoteXPCValue = .dictionary([
            ("CoreDevice.CoreDeviceDDIProtocolVersion", .int64(0)),
            ("CoreDevice.action", .dictionary([])),
            ("CoreDevice.coreDeviceVersion", version),
            ("CoreDevice.deviceIdentifier",
             .string(UUID().uuidString)),
            ("CoreDevice.featureIdentifier",
             .string("com.apple.coredevice.feature.launchapplication")),
            ("CoreDevice.input", .dictionary([
                ("applicationSpecifier", .dictionary([
                    ("bundleIdentifier", .dictionary([
                        ("_0", .string(bundleID))]))])),
                ("options", .dictionary([
                    ("arguments", .array([])),
                    ("environmentVariables", .dictionary([])),
                    ("standardIOUsesPseudoterminals", .bool(true)),
                    ("startStopped", .bool(stopped)),
                    ("terminateExisting", .bool(true)),
                    ("user", .dictionary([("active", .bool(true))])),
                    ("platformSpecificOptions", .data(emptyPlist)),
                ])),
                ("standardIOIdentifiers", .dictionary([])),
            ])),
            ("CoreDevice.invocationIdentifier",
             .string(UUID().uuidString)),
        ])
        try x.send(request, wantingReply: true)
        let reply = try x.recv()
        guard let output = reply["CoreDevice.output"],
              output.dictionaryPairs != nil else {
            let error = reply["CoreDevice.error"].map {
                "\($0.toPlain())"
            } ?? "no answer"
            throw JITError("the device did not launch the app: \(error)")
        }
        guard let pid = output["processToken"]?["processIdentifier"]?
                .int64Value else {
            throw JITError("the launch answer has no process id")
        }
        return pid
    }

    // MARK: - debugserver

    /// Enables JIT for `bundleID` and starts the app. A served app
    /// is served on a thread of its own: this returns once the app
    /// runs. Apps ask for their JIT memory as they start, then
    /// detach; while NovaForge is stopped in the background a
    /// request waits until it runs again (the keep-alive held by
    /// the serve thread covers the usual window).
    static func enable(
        _ session: DeviceSession, bundleID: String, name: String,
        script: JITScript,
        progress: (String) -> Void) throws -> String {
        Diagnostics.logDevice("jit: \(bundleID) with \(script.label)")
        progress("Starting \(name)")
        // An app that is only attached and detached starts running:
        // one started stopped stayed frozen after the detach.
        let pid = try launch(session, bundleID: bundleID,
                             stopped: script != .detach)
        Diagnostics.logDevice("jit: \(bundleID) launched as pid \(pid)")
        progress("Attaching the debugger")
        let conn: DeviceTCPConnection
        do {
            conn = try session.openService([debugProxy])
        } catch {
            throw JITError(
                "debugserver is not offered by the device yet "
                + "(developer disk image not installed, or Developer "
                + "Mode off): \(errorText(error))")
        }
        var handed = false
        defer { if !handed { conn.close() } }
        let gdb = GDB(conn: conn)
        let attach: String
        do {
            try gdb.sendRaw(Data("++".utf8))
            if try gdb.command("QStartNoAckMode") == "OK" {
                gdb.ack = false
            }
            attach = try gdb.command(
                "vAttach;\(String(pid, radix: 16))")
        } catch {
            throw JITError(
                "debugserver did not answer: \(errorText(error))")
        }
        if attach.hasPrefix("E") {
            throw JITError(
                "debugserver could not attach (\(attach)).")
        }
        if script == .detach {
            // Attach and detach is all JIT took before iOS 26. On
            // iPhones with TXM it only marks the app as debugged:
            // memory becomes executable only through the brk
            // requests apps made for iOS 26 send.
            _ = try? gdb.command("D")
        } else {
            handed = true
            serveInBackground(gdb: gdb, conn: conn, script: script,
                              name: name)
        }
        return "\(name) started with JIT."
    }

    private static var servingCount = 0
    private static let servingLock = NSLock()

    private static func serveInBackground(
        gdb: GDB, conn: DeviceTCPConnection, script: JITScript,
        name: String) {
        servingLock.lock()
        servingCount += 1
        let first = servingCount == 1
        servingLock.unlock()
        if first { KeepAlive.shared.start() }
        let thread = Thread {
            do {
                let how = try serve(gdb: gdb, script: script)
                if how != "ended" { _ = try? gdb.command("D") }
                Diagnostics.logDevice("jit: \(name) \(how)")
            } catch {
                // The tunnel went (NovaForge stopped in the
                // background, another pairing): the app runs on
                // with what it was given.
                Diagnostics.logDevice(
                    "jit: serving \(name) ended: \(errorText(error))")
            }
            conn.close()
            servingLock.lock()
            servingCount -= 1
            let last = servingCount == 0
            servingLock.unlock()
            if last { KeepAlive.shared.stop() }
        }
        thread.name = "jit-serve"
        thread.start()
    }

    /// Serves the app's JIT requests until it detaches (or the one
    /// legacy one): "detached", or "ended" when the app quit.
    private static func serve(gdb: GDB, script: JITScript) throws -> String {
        var served = 0
        while true {
            let stop = try gdb.command("c", timeout: 24 * 3600)
            guard let tid = threadOf(stop),
                  let pc = register(stop, "20") else {
                if stop.hasPrefix("W") || stop.hasPrefix("X") {
                    return "ended"
                }
                continue
            }
            let word = try gdb.command(
                "m\(String(pc, radix: 16)),4")
            let insn = UInt32(
                truncatingIfNeeded: UInt64(
                    String(word.prefix(8)).reversedPairs, radix: 16) ?? 0)
            let immediate = (insn >> 5) & 0xFFFF
            let ours = insn & 0xFFE0_001F == 0xD420_0000 && (
                (script == .legacy && immediate == 0x69)
                || (script == .universal
                    && [0xF00D, 0x69, 0x68].contains(immediate)))
            if !ours {
                // Not a request: the signal goes back to the app,
                // as without a debugger (a brk of its own included:
                // kept, it would trap again at once, forever).
                if stop.count >= 3 {
                    let signal = String(stop.dropFirst().prefix(2))
                    _ = try gdb.command("vCont;S\(signal):\(tid)")
                }
                continue
            }
            let x0 = register(stop, "00") ?? 0
            let x1 = register(stop, "01") ?? 0
            let x16 = register(stop, "10") ?? 0
            // Moves the thread past the brk.
            let skip = "P20=\(leHex(pc + 4));thread:\(tid);"
            if script == .legacy && immediate == 0x69 {
                try prepareRegion(gdb: gdb, start: x0, size: x1)
                _ = try gdb.command(skip)
                return "detached"
            }
            if script == .universal && immediate == 0xF00D {
                _ = try gdb.command(skip)
                if x16 == 0 { return "detached" }
                if x16 == 1 && (x0 != 0 || x1 != 0) {
                    var page = x0
                    if page == 0 {
                        let reply = try gdb.command(
                            "_M\(String(x1, radix: 16)),rx")
                        guard let parsed = UInt64(
                            reply.trimmingCharacters(
                                in: .whitespaces), radix: 16)
                        else {
                            throw JITError("no RX memory: \(reply)")
                        }
                        page = parsed
                    }
                    try prepareRegion(gdb: gdb, start: page, size: x1)
                    _ = try gdb.command(
                        "P0=\(leHex(page));thread:\(tid);")
                    served += 1
                    Diagnostics.logDevice(
                        "jit: region \(served) ready at "
                        + "\(String(page, radix: 16)) (\(x1) bytes)")
                } else if x16 == 2 {
                    Diagnostics.logDevice(
                        "jit: the app sent a script of its own "
                        + "(StikDebug's script engine): not run")
                } else if x16 != 1 {
                    Diagnostics.logDevice(
                        "jit: command \(x16) is unknown")
                }
            } else if script == .universal && immediate == 0x69 {
                _ = try gdb.command(skip)
                _ = try gdb.command(
                    "P0=\(leHex(0xE000_0069));thread:\(tid);")
            } else if script == .universal && immediate == 0x68 {
                // A script of the app's own for StikDebug's
                // JavaScript engine: NovaForge runs none; the app
                // goes on.
                _ = try gdb.command(skip)
                Diagnostics.logDevice(
                    "jit: the app sent a script of its own "
                    + "(StikDebug's script engine): not run")
            }
        }
    }

    /// Writes one byte to every 16 KiB page of the region, which
    /// makes the pages usable for JIT.
    private static func prepareRegion(
        gdb: GDB, start: UInt64, size: UInt64) throws {
        let page: UInt64 = 16384
        let pages = size == 0 ? 0 : Int((size + page - 1) / page)
        var at = 0
        while at < pages {
            let batch = Array(at..<min(at + 128, pages))
            var out = Data()
            for index in batch {
                let packet = "M\(String(start + UInt64(index) * page, radix: 16)),1:69"
                out.append(GDB.packet(packet))
            }
            try gdb.sendRaw(out)
            for _ in batch { _ = try gdb.response() }
            at += batch.count
        }
    }

    /// A register from a stop reply ("…;10:0011223344556677;…"),
    /// little-endian hex.
    private static func register(_ stop: String,
                                 _ number: String) -> UInt64? {
        let key = ";\(number):"
        let start: String.Index
        if let range = stop.range(of: key) {
            start = range.upperBound
        } else if stop.hasPrefix(number + ":") {
            start = stop.index(stop.startIndex, offsetBy: 3)
        } else {
            return nil
        }
        let hex = String(stop[start...].prefix(16))
        guard hex.count == 16 else { return nil }
        return UInt64(hex.reversedPairs, radix: 16)
    }

    private static func threadOf(_ stop: String) -> String? {
        guard let range = stop.range(of: "thread:") else { return nil }
        return String(stop[range.upperBound...]
            .split(separator: ";").first ?? "")
    }

    private static func leHex(_ value: UInt64) -> String {
        (0..<8).map {
            String(format: "%02x",
                   UInt8((value >> UInt64(8 * $0)) & 0xFF))
        }.joined()
    }
}

private extension String {
    /// "00112233" -> "33221100": byte pairs reversed, for reading
    /// little-endian hex values.
    var reversedPairs: String {
        let chars = Array(self)
        guard chars.count % 2 == 0 else { return self }
        var out = ""
        var index = chars.count - 2
        while index >= 0 {
            out.append(chars[index])
            out.append(chars[index + 1])
            index -= 2
        }
        return out
    }
}

extension RemoteXPCValue {
    /// Raw unsigned view of int64/uint64/date values.
    var uint64Raw: UInt64? {
        switch self {
        case .uint64(let value), .date(let value): return value
        case .int64(let value):
            return value >= 0 ? UInt64(value) : nil
        default: return nil
        }
    }
}

/// GDB remote serial protocol to debugserver, acknowledgements off
/// once negotiated.
final class GDB {
    private let conn: DeviceTCPConnection
    var ack = true

    init(conn: DeviceTCPConnection) { self.conn = conn }

    static func packet(_ text: String) -> Data {
        let bytes = [UInt8](text.utf8)
        let sum = bytes.reduce(0) { ($0 + Int($1)) & 0xFF }
        var out = Data("$".utf8)
        out.append(contentsOf: bytes)
        out.append(contentsOf: [UInt8](
            String(format: "#%02x", sum).utf8))
        return out
    }

    func sendRaw(_ data: Data) throws {
        try conn.writeAll(data, timeout: 120)
    }

    func command(_ packet: String,
                 timeout: TimeInterval = 20) throws -> String {
        try sendRaw(Self.packet(packet))
        return try response(timeout: timeout)
    }

    /// One reply packet, with run-length encoding and escapes undone.
    func response(timeout: TimeInterval = 20) throws -> String {
        func byte() throws -> UInt8 {
            try conn.readExact(1, timeout: timeout)[0]
        }
        while try byte() != UInt8(ascii: "$") {}
        var out: [UInt8] = []
        while true {
            let value = try byte()
            if value == UInt8(ascii: "#") { break }
            if value == UInt8(ascii: "}") {
                out.append(try byte() ^ 0x20)
            } else if value == UInt8(ascii: "*") {
                let count = max(Int(try byte()) - 29, 0)
                if let last = out.last {
                    out.append(contentsOf: [UInt8](
                        repeating: last, count: count))
                }
            } else {
                out.append(value)
            }
        }
        _ = try byte()
        _ = try byte()
        if ack { try sendRaw(Data("+".utf8)) }
        return String(decoding: out, as: UTF8.self)
    }
}
