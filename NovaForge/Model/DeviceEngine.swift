import Foundation

/// Real device/signing engine for the rebase: the proven base app
/// (pairing, Apple ID login, portal) plus the NovaForge v6.6 device
/// chain (WireGuard loopback, device session, IPA signing/install,
/// profile refresh) ported in Device/ and Sign/.
///
/// Nothing here fakes success: every step either talks to Apple / the
/// phone or throws.
@MainActor
final class DeviceEngine {
    let wg = WGLoop()
    private var session: DeviceSession?

    init() {
        wg.onLog = { line in Diagnostics.logDevice(line) }
        // Start the loopback server at app launch, not on the
        // Connect tap: the user turns the tunnel on inside the
        // WireGuard app, and its handshake to 127.0.0.1:51820
        // must be answered while NovaForge is in the background
        // (AppModel holds KeepAlive for that window).
        ensureTunnelServer()
        // Prove the WireGuard crypto on this device once per
        // launch; Diagnostics shows "wg self-test: ok" or the
        // failing stage, separate from tunnel/app issues.
        DispatchQueue.global(qos: .utility).async {
            WGLoop.runSelfTest { line in
                Diagnostics.logDevice(line)
            }
        }
    }

    /// Idempotent: starts the WireGuard loopback server if it is
    /// not already listening.
    func ensureTunnelServer() {
        // Always ask WGLoop, even when isRunning: start() is a
        // no-op while the receive loop is alive, but rebinds
        // the socket when the loop died (e.g. across a
        // suspend/resume). Returning early here on isRunning
        // alone left a dead loop unlistened-to forever.
        let wasRunning = wg.isRunning
        let started = wg.start()
        if !wasRunning || !started {
            Diagnostics.logDevice(
                "wg: ensure server -> "
                + "\(started ? "listening" : "failed")"
                + (wg.lastError.map { " (\($0))" } ?? ""))
        }
    }

    // MARK: - Session

    /// Connects to this iPhone through the NovaForge tunnel using the
    /// saved pairing record. Reuses a live session.
    func connect(record: PairingRecord?) async throws -> DeviceSession {
        if let session, session.isConnected { return session }
        guard let record else {
            throw EngineError.message(
                "Pair this iPhone first (Account tab → Start pairing).")
        }
        // The WireGuard tunnel needs the loopback server listening
        // on 127.0.0.1:51820. It starts at app launch; ensure it
        // here too in case it was stopped.
        ensureTunnelServer()
        let fresh = DeviceSession(record: record)
        try await fresh.connect()
        session = fresh
        Diagnostics.logDevice(
            "device: connected (\(fresh.deviceName), "
            + "services: \(fresh.serviceNames.count))")
        return fresh
    }

    func disconnect() {
        session?.close()
        session = nil
    }

    var isConnected: Bool { session?.isConnected ?? false }

    // MARK: - Installed apps

    /// Only apps installed through pairing (development-signed):
    /// App Store and system apps are filtered out. An app counts
    /// when it has a provisioning profile on the phone, NovaForge
    /// signed it before (registry), its signer is a development
    /// certificate, or its bundle id ends in a team-id suffix.
    func scanApps(record: PairingRecord?,
                  log: @escaping LogSink) async throws -> [InstalledApp] {
        let session = try await connect(record: record)
        let apps = try await session.installedApps()
        let expiry = await profileExpiry(session: session)
        let known = registry()
        let now = Date().timeIntervalSince1970
        var byProfile = 0, bySigner = 0, byRegistry = 0, bySuffix = 0
        let mine = apps.filter { app in
            if expiry[app.bundleID] != nil {
                byProfile += 1; return true
            }
            if app.isDevelopmentSigned {
                bySigner += 1; return true
            }
            if known[app.bundleID] != nil {
                byRegistry += 1; return true
            }
            if Self.hasTeamIDSuffix(app.bundleID) {
                bySuffix += 1; return true
            }
            return false
        }
        let out = mine.map { app -> InstalledApp in
            var days: Int? = nil
            if let end = expiry[app.bundleID] {
                days = max(0, Int(((end - now) / 86400).rounded(.up)))
            }
            return InstalledApp(name: app.name, ident: app.bundleID,
                                daysLeft: days)
        }.sorted { $0.name.lowercased() < $1.name.lowercased() }
        Diagnostics.logDevice(
            "scan: \(apps.count) user app(s) on phone, "
            + "\(out.count) development-signed shown "
            + "(profile \(byProfile), signer \(bySigner), "
            + "registry \(byRegistry), team suffix \(bySuffix))")
        log(.ok, "[ok] Found \(out.count) app(s) installed "
            + "through pairing")
        return out
    }

    /// "...TEAMID1234" ending: the shape signing tools give the
    /// bundle ids they create for a free team.
    private static func hasTeamIDSuffix(_ bundleID: String) -> Bool {
        guard let dot = bundleID.lastIndex(of: ".") else {
            return false
        }
        let suffix = bundleID[bundleID.index(after: dot)...]
        return suffix.count == 10 && suffix.allSatisfy {
            $0.isUppercase || $0.isNumber
        }
    }

    /// Latest profile expiry per bundle id on the phone (unix seconds).
    private func profileExpiry(
        session: DeviceSession) async -> [String: TimeInterval] {
        var out: [String: TimeInterval] = [:]
        let profiles = (try? await session.installedProfiles()) ?? []
        for profile in profiles {
            guard let expires = profile.expires else { continue }
            let stamp = expires.timeIntervalSince1970
            if stamp > (out[profile.appID] ?? 0) {
                out[profile.appID] = stamp
            }
        }
        return out
    }

    // MARK: - Signed-app registry (which App IDs we signed, for refresh)

    private var registryURL: URL {
        NovaForgePaths.file("signed-apps.plist")
    }

    func registry() -> [String: [String: Any]] {
        guard let data = try? Data(contentsOf: registryURL),
              let dict = Plist.parse(data) else { return [:] }
        var out: [String: [String: Any]] = [:]
        for (key, value) in dict {
            if let entry = Plist.asDict(value) { out[key] = entry }
        }
        return out
    }

    private func registryAdd(_ items: [String: [String: Any]]) {
        var all = registry()
        for (key, value) in items { all[key] = value }
        let data = Plist.serialize(all)
        if !data.isEmpty {
            try? NovaForgePaths.writePrivate(data, to: registryURL)
        }
    }

    // MARK: - Sign & install

    func signAndInstall(ipa url: URL, options: SignOptions,
                        apple: AppleLoginService,
                        record: PairingRecord?,
                        log: @escaping LogSink,
                        progress: @escaping Progress) async throws {
        func stage(_ fraction: Double, _ message: String) {
            progress(fraction, message)
            log(.info, message)
            Diagnostics.logDevice("sign: \(message)")
        }

        stage(0.05, "Connecting to the phone")
        let session = try await connect(record: record)
        let portal = try await apple.portal()
        let team = try await apple.team(portal)

        let udid = session.udid.isEmpty ? (record?.peer.udid ?? "")
                                        : session.udid
        guard !udid.isEmpty else {
            throw EngineError.message(
                "The pairing record has no device UDID; pair again.")
        }
        stage(0.10, "Registering this device with the team")
        try await portal.ensureDevice(
            team: team.id, udid: udid,
            name: session.deviceName.isEmpty ? "iPhone"
                                             : session.deviceName)

        stage(0.15, "Getting the signing certificate")
        let cert: DevCert
        do {
            cert = try await portal.certificate(team: team.id)
        } catch let e as PortalError where e.code == Portal.certsFull {
            throw EngineError.message(
                "This team already has the most development "
                + "certificates Apple allows (code 7460).")
        }
        let key = try SigningKey.loadOrCreate()

        stage(0.20, "Reading \(url.lastPathComponent)")
        let bundles = try IPASigner.bundles(inIPAAt: url)
        guard let main = bundles.first else {
            throw EngineError.message("No app found in this IPA.")
        }

        var wantRAM = options.ramMode == .on
        if options.ramMode == .auto {
            let original = (try? IPASigner.originalEntitlements(
                inIPAAt: url)) ?? [:]
            let ramKeys = [
                "com.apple.developer.kernel.increased-memory-limit",
                "com.apple.developer.kernel.extended-virtual-addressing",
            ]
            wantRAM = ramKeys.contains { (original[$0] as? Bool) == true }
            log(.info, "More RAM: " + (wantRAM
                ? "the app asks for it, enabled"
                : "the app does not ask for it"))
        }

        stage(0.30, "Assigning App IDs")
        var existing = try await portal.appIds(team: team.id)
        func getOrCreate(_ identifier: String,
                         _ name: String) async throws -> AppId {
            if let found = existing.first(
                where: { $0.identifier == identifier }) {
                return found
            }
            let created = try await portal.addAppId(
                team: team.id, identifier: identifier, name: name)
            existing.append(created)
            return created
        }

        let wanted = IPASigner.defaultBundleID(original: main.bundleID,
                                               teamID: team.id)
        let mainApp: AppId
        if let reuse = options.reuseAppID {
            guard let found = existing.first(
                where: { $0.identifier == reuse }) else {
                throw EngineError.message(
                    "The App ID \(reuse) is no longer on this team. "
                    + "Choose another one to reuse.")
            }
            mainApp = found
            log(.info, "Reusing the existing App ID \(reuse)")
        } else {
            do {
                mainApp = try await getOrCreate(wanted, main.name)
            } catch {
                throw EngineError.message(
                    "Could not create App ID \(wanted): "
                    + "\(errorText(error))\n"
                    + "Free teams hold \(Portal.freeAppIDs) App IDs. "
                    + "Turn on \"Reuse an App ID\" in the Sign tab "
                    + "and pick an existing one.")
            }
        }
        let mainNew = mainApp.identifier
        log(.info, "App ID for \(main.name): \(mainNew)")

        var assigned: [String: AppId] = [main.bundleID: mainApp]
        var seenChildIDs: Set<String> = []
        for bundle in bundles.dropFirst() {
            if bundle.kind == .framework { continue }
            if options.removeExtensions && bundle.isExtension { continue }
            // One App ID per original bundle id: a duplicate bundle
            // (nested copy) shares the first one's assignment instead
            // of registering again.
            if assigned[bundle.bundleID] != nil { continue }
            let childID = IPASigner.childBundleID(
                mainOld: main.bundleID, mainNew: mainNew,
                bundleID: bundle.bundleID, teamID: team.id)
            if seenChildIDs.contains(childID) {
                if let shared = assigned.values.first(
                    where: { $0.identifier == childID }) {
                    assigned[bundle.bundleID] = shared
                    continue
                }
            }
            seenChildIDs.insert(childID)
            do {
                assigned[bundle.bundleID] =
                    try await getOrCreate(childID, bundle.name)
            } catch {
                if bundle.isExtension {
                    throw EngineError.message(
                        "Could not create App ID \(childID) for the "
                        + "extension \(bundle.name): "
                        + "\(errorText(error))\n"
                        + "Set Extensions to Remove to sign "
                        + "without extensions, or free an App ID slot.")
                }
                throw error
            }
        }

        if wantRAM {
            do {
                try await portal.addIncreasedMemory(team: team.id,
                                                    app: mainApp)
                log(.ok, "Increased Memory Limit enabled")
            } catch {
                log(.warn, "Increased memory not enabled: "
                    + errorText(error))
            }
        }

        stage(0.45, "Downloading provisioning profiles")
        var assignments: [String: BundleAssignment] = [:]
        for bundle in bundles {
            guard let appID = assigned[bundle.bundleID] else { continue }
            var profile = try await portal.profile(team: team.id,
                                                   app: appID)
            // A profile issued before NovaForge's certificate existed
            // (or before this device was registered) does not list
            // them, and iOS then refuses the install. Re-download a
            // few times so Apple can catch up instead of signing
            // with a stale profile.
            for attempt in 1...3
            where !Self.profileReady(profile, certDER: cert.der,
                                      udid: udid) {
                log(.warn, "Provisioning profile is stale "
                    + "(attempt \(attempt)); downloading it again")
                try await Task.sleep(nanoseconds: 2_000_000_000)
                profile = try await portal.profile(team: team.id,
                                                   app: appID)
            }
            guard Self.profileReady(profile, certDER: cert.der,
                                    udid: udid) else {
                throw EngineError.message(
                    "Apple's provisioning profile for "
                    + "\(appID.identifier) does not include "
                    + "NovaForge's certificate or this device yet. "
                    + "Wait a minute and sign again.")
            }
            var entitlements = (try? IPASigner.profileEntitlements(
                profile)) ?? [:]
            entitlements["application-identifier"] =
                "\(team.id).\(appID.identifier)"
            entitlements["com.apple.developer.team-identifier"] = team.id
            assignments[bundle.bundleID] = BundleAssignment(
                newBundleID: appID.identifier, profile: profile,
                entitlements: entitlements)
        }

        let identity = SigningIdentity(certDER: cert.der,
                                       key: RSAKey(secKey: key),
                                       teamID: team.id)
        let baseName = url.deletingPathExtension().lastPathComponent
        let output = NovaForgePaths.exports
            .appendingPathComponent(baseName + "-signed.ipa")
        try? FileManager.default.removeItem(at: output)

        stage(0.55, "Signing \(url.lastPathComponent) on-device")
        let report: (String) -> Void = { message in
            progress(0.65, message)
            Diagnostics.logDevice("sign: \(message)")
        }
        let removeExtensions = options.removeExtensions
        try await runBlocking {
            try IPASigner.sign(
                ipaAt: url, outputURL: output, identity: identity,
                assignments: assignments,
                removeExtensions: removeExtensions, progress: report)
        }
        let checks = (try? IPASigner.verify(ipaAt: output)) ?? []
        for line in checks { log(.info, "verify: \(line)") }

        let kids = assigned.values.map { $0.identifier }
            .filter { $0 != mainNew }.sorted()
        var items: [String: [String: Any]] = [:]
        for (oldID, appID) in assigned {
            var entry: [String: Any] = [
                "name": oldID == main.bundleID ? main.name
                                               : appID.identifier,
                "ram": wantRAM && oldID == main.bundleID,
            ]
            if oldID == main.bundleID { entry["kids"] = kids }
            items[appID.identifier] = entry
        }
        registryAdd(items)

        stage(0.80, "Uploading & installing")
        var live = session
        if !live.isConnected {
            live = try await connect(record: record)
        }
        do {
            try await live.installIPA(at: output) { message in
                progress(0.90, message)
            }
        } catch {
            throw EngineError.message(
                "Signed IPA is saved as \(output.lastPathComponent) "
                + "but installing failed: "
                + errorText(error))
        }
        if !options.keep {
            try? FileManager.default.removeItem(at: output)
        }
        progress(1, "Installed")
        log(.ok, "[ok] \(main.name) installed (App ID \(mainNew))")
    }

    /// True when the profile lists this signing certificate and
    /// this device (an empty device list means all devices).
    private static func profileReady(_ profile: Data, certDER: Data,
                                     udid: String) -> Bool {
        guard let plist = try? IPASigner.profilePlist(profile)
        else { return false }
        let certs = (plist["DeveloperCertificates"] as? [Any]) ?? []
        let hasCert = certs.contains { entry in
            if let data = entry as? Data { return data == certDER }
            if let data = entry as? NSData {
                return (data as Data) == certDER
            }
            return false
        }
        guard hasCert else { return false }
        let devices = (plist["ProvisionedDevices"] as? [Any]) ?? []
        if devices.isEmpty { return true }
        func norm(_ value: String) -> String {
            value.replacingOccurrences(of: "-", with: "")
                .lowercased()
        }
        return devices.contains { entry in
            guard let text = entry as? String else { return false }
            return norm(text) == norm(udid)
        }
    }

    private func runBlocking(
        _ work: @escaping () throws -> Void) async throws {
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    try work()
                    continuation.resume()
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    // MARK: - Refresh profiles

    /// Refreshes one installed app (and its extension App IDs).
    /// The App ID is always renewed too; there is no toggle.
    func refresh(ident: String,
                 apple: AppleLoginService,
                 record: PairingRecord?,
                 log: @escaping LogSink,
                 progress: @escaping Progress) async throws {
        let summary = try await refreshFlow(
            only: ident, apple: apple, record: record,
            log: log, progress: progress)
        log(.ok, "[ok] \(summary)")
    }

    /// Refreshes every installed app signed with this Apple ID.
    func refreshAll(apple: AppleLoginService,
                    record: PairingRecord?,
                    log: @escaping LogSink,
                    progress: @escaping Progress) async throws -> String {
        try await refreshFlow(only: nil, apple: apple,
                              record: record, log: log,
                              progress: progress)
    }

    /// Same flow as the Python refresh: no re-signing, the app
    /// keeps its data; each App ID is renewed, a fresh profile is
    /// downloaded and installed on the phone via misagent, and
    /// the phone's profile list is checked afterwards.
    /// Internet-side retry for the mobile-data flow: the phone
    /// link is made with Mobile Data OFF, then the user turns
    /// it back ON for Apple's servers. If Refresh is tapped
    /// before the internet is back, wait and retry instead of
    /// failing at once (the Python app prompts for exactly
    /// this order). Only network-looking errors retry; Apple
    /// refusals (e.g. 7460) throw straight away.
    private func internetRetry<T>(
        _ label: String,
        log: @escaping LogSink,
        _ work: () async throws -> T) async throws -> T {
        var attempt = 0
        while true {
            do {
                return try await work()
            } catch {
                attempt += 1
                let text = errorText(error).lowercased()
                let network = [
                    "offline", "not connected", "timed out",
                    "timeout", "network", "internet",
                    "cannot find host", "could not connect",
                    "connection was lost", "dns",
                    "developer services:",
                ].contains { text.contains($0) }
                guard network, attempt <= 12 else { throw error }
                log(.warn, "Waiting for internet — turn Mobile "
                    + "Data ON now; \(label) continues by itself "
                    + "(\(attempt)/12)")
                Diagnostics.logDevice(
                    "refresh: waiting for internet, attempt "
                    + "\(attempt): \(errorText(error))")
                try await Task.sleep(
                    nanoseconds: 5_000_000_000)
            }
        }
    }

    private func refreshFlow(only: String?,
                             apple: AppleLoginService,
                             record: PairingRecord?,
                             log: @escaping LogSink,
                             progress: @escaping Progress)
        async throws -> String {
        func stage(_ fraction: Double, _ message: String) {
            progress(fraction, message)
            log(.info, message)
            Diagnostics.logDevice("refresh: \(message)")
        }
        guard record != nil else {
            throw EngineError.message(
                "Pair this iPhone first (Account tab, step 1), "
                + "then refresh.")
        }
        stage(0.05, "Connecting to the phone")
        var session = try await connect(record: record)
        stage(0.10, "Checking Apple ID and team")
        let (portal, team) = try await internetRetry(
            "Refresh", log: log) {
            let portal = try await apple.portal()
            let team = try await apple.team(portal)
            return (portal, team)
        }
        let udid = session.udid.isEmpty ? (record?.peer.udid ?? "")
                                        : session.udid
        if !udid.isEmpty {
            try await internetRetry("Refresh", log: log) {
                try await portal.ensureDevice(
                    team: team.id, udid: udid,
                    name: session.deviceName.isEmpty ? "iPhone"
                                                     : session.deviceName)
            }
        } else {
            log(.warn, "No device UDID known; skipping device "
                + "registration")
        }
        stage(0.15, "Checking the signing certificate")
        do {
            _ = try await internetRetry("Refresh", log: log) {
                try await portal.certificate(team: team.id)
            }
        } catch let e as PortalError where e.code == Portal.certsFull {
            // Keep the 7460 in the message so the automatic
            // revoke prompt appears, like in the sign flow.
            throw EngineError.message(
                "This team already has the most development "
                + "certificates Apple allows (code 7460).")
        }
        stage(0.20, "Loading App IDs")

        var ids: [String: AppId] = [:]
        let listedIDs = try await internetRetry(
            "Refresh", log: log) {
            try await portal.appIds(team: team.id)
        }
        for app in listedIDs {
            ids[app.identifier] = app
        }
        let known = registry()
        let installed: [InstalledAppInfo]
        do {
            installed = try await session.installedApps()
        } catch {
            // The session can drop when Mobile Data toggles;
            // reconnect once instead of failing the refresh.
            log(.warn, "Phone link dropped; reconnecting…")
            disconnect()
            session = try await connect(record: record)
            installed = try await session.installedApps()
        }
        var mine = installed.filter { app in
            ids[app.bundleID] != nil
                || app.bundleID.hasSuffix("." + team.id)
                || known[app.bundleID] != nil
        }
        if let only {
            mine = mine.filter { $0.bundleID == only }
            if mine.isEmpty {
                // Not recognised as ours: still try the App ID itself
                // when Apple lists it, otherwise say so plainly.
                guard ids[only] != nil else {
                    throw EngineError.message(
                        "\(only) was not signed with this Apple ID, "
                        + "so there is no profile to refresh.")
                }
                mine = [InstalledAppInfo(bundleID: only, name: only,
                                         version: "")]
            }
        }
        if mine.isEmpty {
            return "None of the installed apps was signed with this "
                + "Apple ID. Sign one first (Sign tab)."
        }

        let before = await profileExpiry(session: session)
        var done = 0
        var failures: [String] = []
        let total = max(mine.count, 1)
        for (index, app) in mine.enumerated() {
            let kids = (known[app.bundleID]?["kids"] as? [String]) ?? []
            let related = ([app.bundleID] + kids)
                .sorted(by: { $0.count < $1.count })
            for identifier in related {
                do {
                    if !session.isConnected {
                        session = try await connect(record: record)
                    }
                    let ram = (known[identifier]?["ram"] as? Bool)
                        ?? false
                    var appID = ids[identifier]
                    if appID == nil {
                        let name = (known[identifier]?["name"]
                            as? String) ?? app.name
                        appID = try await portal.addAppId(
                            team: team.id, identifier: identifier,
                            name: name)
                        ids[identifier] = appID
                        log(.info, "App ID re-created: \(identifier)")
                        if ram {
                            try? await portal.addIncreasedMemory(
                                team: team.id, app: appID!)
                        }
                    } else {
                        appID = try await renewAppID(
                            portal: portal, team: team.id,
                            app: appID!, wantRAM: ram, log: log)
                        ids[identifier] = appID
                    }
                    guard let finalID = appID else { continue }
                    let profile = try await internetRetry(
                        "Refresh", log: log) {
                        try await portal.profile(
                            team: team.id, app: finalID)
                    }
                    do {
                        try await session.installProfile(profile)
                    } catch {
                        log(.warn, "Phone link dropped; "
                            + "reconnecting…")
                        disconnect()
                        session = try await connect(
                            record: record)
                        try await session.installProfile(profile)
                    }
                    done += 1
                    progress(0.1 + 0.85 * Double(index + 1)
                             / Double(total),
                             "Refreshed \(identifier)")
                    log(.ok, "Refreshed \(identifier)")
                } catch {
                    failures.append("\(identifier): "
                        + errorText(error))
                    log(.bad, "Refresh failed \(identifier): "
                        + errorText(error))
                }
            }
        }
        let after = await profileExpiry(session: session)
        for app in mine {
            let old = before[app.bundleID] ?? 0
            let new = after[app.bundleID] ?? 0
            if new > old + 60 {
                log(.ok, "Confirmed \(app.name): profile now ends "
                    + "\(Date(timeIntervalSince1970: new))")
            } else if new > 0 {
                log(.warn, "Warning \(app.name): phone still shows "
                    + "profile ending "
                    + "\(Date(timeIntervalSince1970: new))")
            }
        }
        if done == 0 && !failures.isEmpty {
            throw EngineError.message(
                "Refresh failed: "
                + failures.joined(separator: "; "))
        }
        progress(1, "Done")
        var summary = "\(done) profile(s) installed. "
            + "Next refresh within 6 days."
        if !failures.isEmpty {
            summary += " Failures: " + failures.joined(separator: "; ")
        }
        Diagnostics.logDevice("refresh: \(summary)")
        return summary
    }

    /// Fresh 7 days for an App ID: harmless update first; if Apple
    /// keeps the old end date, delete and re-create the same id.
    private func renewAppID(portal: Portal, team: String, app: AppId,
                            wantRAM: Bool,
                            log: @escaping LogSink) async throws -> AppId {
        let now = Date().timeIntervalSince1970
        if app.expires == 0 || Double(app.expires) - now > 6.5 * 86400 {
            return app
        }
        do {
            _ = try await portal.touchAppId(team: team, app: app)
            let list = try await portal.appIds(team: team)
            if let fresh = list.first(
                where: { $0.identifier == app.identifier }),
               fresh.expires > app.expires + 3600 {
                return fresh
            }
        } catch {
            log(.warn, "App ID update: \(errorText(error))")
        }
        try await portal.deleteAppId(team: team, app: app)
        let created = try await portal.addAppId(
            team: team, identifier: app.identifier, name: app.name)
        if wantRAM {
            try? await portal.addIncreasedMemory(team: team,
                                                 app: created)
        }
        return created
    }

    // MARK: - JIT

    /// Enables JIT for one scanned app and starts it, the Python
    /// flow: install the developer disk image once when cryptexd
    /// offers it and it is missing (older iPhones have no
    /// cryptexd; the check is then skipped, as in Python), refresh
    /// the session so debugserver appears, launch the app and
    /// attach. Served apps keep being served on JIT's own thread.
    func enableJIT(app: InstalledApp,
                   script override: JITScript? = nil,
                   record: PairingRecord?,
                   log: @escaping LogSink,
                   progress: @escaping Progress) async throws {
        func stage(_ fraction: Double, _ message: String) {
            progress(fraction, message)
            log(.info, message)
            Diagnostics.logDevice("jit: \(message)")
        }
        stage(0.05, "Connecting to the phone")
        var session = try await connect(record: record)
        let script = override ?? JIT.scriptFor(name: app.name, bundleID: app.ident)
        stage(0.10, "Checking the developer disk image")
        var have = true
        do {
            have = try await session.performBlocking {
                try JIT.ddiInstalled(session)
            }
        } catch {
            log(.warn, "Disk image check skipped: \(errorText(error))")
            Diagnostics.logDevice(
                "jit: disk image check skipped: \(errorText(error))")
            have = true
        }
        if !have {
            stage(0.20, "Installing the developer disk image (one time)")
            let installedNow = try await session.performBlocking {
                try JIT.ensureDDI(session) { message in
                    progress(0.45, message)
                    Diagnostics.logDevice("jit: \(message)")
                }
            }
            if installedNow {
                // debugserver only appears in a fresh RSD list.
                disconnect()
                stage(0.70, "Reconnecting to the phone")
                session = try await connect(record: record)
            }
        }
        stage(0.80, "Starting \(app.name) with JIT")
        let live = session
        let message = try await live.performBlocking {
            try JIT.enable(live, bundleID: app.ident, name: app.name,
                           script: script) { text in
                progress(0.90, text)
            }
        }
        progress(1, message)
        log(.ok, "[ok] \(message)")
        if script != .detach {
            log(.info, "Keep NovaForge running in the background "
                + "while \(app.name) starts; it asks for JIT memory "
                + "as it launches.")
        }
    }

    // MARK: - Certificate export (LiveContainer / .p12)

    /// NovaForge's signing certificate as a .p12, protected by the
    /// certificate's machine id — the file/password pair
    /// LiveContainer imports, and what the
    /// livecontainer://certificate URL carries. Creates or reuses
    /// the certificate exactly like signing does (7460 surfaces in
    /// the message so the automatic revoke prompt appears).
    func exportCertificate(apple: AppleLoginService)
        async throws -> (p12: Data, password: String) {
        let portal = try await apple.portal()
        let team = try await apple.team(portal)
        let cert: DevCert
        do {
            cert = try await portal.certificate(team: team.id)
        } catch let e as PortalError where e.code == Portal.certsFull {
            throw EngineError.message(
                "This team already has the most development "
                + "certificates Apple allows (code 7460).")
        }
        guard !cert.machineID.isEmpty else {
            throw EngineError.message(
                "This certificate has no machine id, so it cannot "
                + "be exported.")
        }
        let key = try SigningKey.loadOrCreate()
        let blob = try P12.make(certDER: cert.der,
                                key: RSAKey(secKey: key),
                                password: cert.machineID,
                                name: "NovaForge")
        Diagnostics.logDevice(
            "cert: exported .p12 (\(blob.count) bytes) for LiveContainer")
        return (blob, cert.machineID)
    }
}
