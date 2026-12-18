import Foundation
import UserNotifications

/// Phase 2 orchestration: pairing, device connection, sign & install,
/// profile refresh, certificate/pairing export. This mirrors the
/// original main module's sign_any / refresh / pairing flows on top of
/// the ported Pairing, DeviceSession and IPASigner modules.

public struct Phase2Error: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

/// Thrown when another installed app already uses the App ID this
/// install would take over; the UI asks, then retries with
/// `allowReplace` set.
public struct SignClashError: Error, CustomStringConvertible {
    public let existingName: String
    public let bundleID: String
    public init(existingName: String, bundleID: String) {
        self.existingName = existingName
        self.bundleID = bundleID
    }
    public var description: String {
        "\"\(existingName)\" is installed on this App ID (\(bundleID)) "
            + "and will be replaced."
    }
}

public struct SignOptions {
    public var install: Bool = true
    /// Existing App ID identifier to take over for the main app;
    /// empty = create/reuse the default "<bundle id>.<team id>".
    public var reuseIdentifier: String = ""
    public var removeExtensions: Bool = false
    public var increasedMemory: Bool = false
    public var allowReplace: Bool = false
    public init() {}
}

extension AppState {

    // MARK: - Pairing

    public func startPairing() async throws {
        logs.log("pair: Pair tapped")
        if isPairing { return }
        let runner = PairingRunner()
        pairingRunner = runner
        await MainActor.run {
            isPairing = true
            pairingCode = ""
            pairingStatus = "Announcing NovaForge as a pairable host…"
            pipError = ""
        }
        requestNotificationPermission()
        // Keep-alive FIRST, before announcing: silent audio under
        // a .playback session, as in the user's other Swift app
        // where pairing succeeded without Picture in Picture.
        KeepAlive.shared.start()
        // PiP on by default (v6.6 proven PiPController design,
        // running together with KeepAlive silent audio as in the
        // user's other app). New defaults key so the stored
        // v6.5 off value does not carry over.
        let pipEnabled = UserDefaults.standard
            .object(forKey: "novaforge.pipEnabled.v2") as? Bool
            ?? true
        logs.log("pair: keep-alive started; PiP "
            + (pipEnabled ? "enabled (default)" : "off"))
        pairingPiP.update(
            headline: "NovaForge", bigText: "Pairing\u{2026}",
            detail: "Settings \u{203A} Privacy & Security "
                + "\u{203A} Developer Mode \u{203A} Pair with NovaForge")
        if pipEnabled {
            pairingPiP.start()
        }
        logs.log("pair: starting")
        do {
            let record = try await runner.run { [weak self] event in
                guard let self = self else { return }
                DispatchQueue.main.async {
                    switch event {
                    case .waiting:
                        self.pairingStatus =
                            "Open Settings → Privacy & Security → "
                            + "Developer Mode → Pair with NovaForge"
                        self.pairingPiP.update(
                            headline: "NovaForge",
                            bigText: "Connected",
                            detail: "Wait for the code\u{2026}")
                    case .code(let code, let attempt):
                        self.logs.log("pair: code shown in app "
                            + "(attempt \(attempt))")
                        self.pairingCode = code
                        self.pairingStatus =
                            "Your code is ready — note it, then "
                            + "open Settings → Developer Mode → "
                            + "Pair with NovaForge and enter it "
                            + "(attempt \(attempt))"
                        self.pairingPiP.update(
                            headline: "NovaForge",
                            bigText: String(code.prefix(3)) + " "
                                + String(code.dropFirst(3)),
                            detail: "Type this on the iPhone "
                                + "\u{00B7} try \(attempt) of 3")
                        KeepAlive.shared.notify(code: code)
                    case .dropped:
                        self.pairingCode = ""
                        self.pairingStatus =
                            "Connection dropped — tap Pair with "
                            + "NovaForge again in Settings; a new "
                            + "code will be issued. NovaForge is "
                            + "still announcing, no need to restart."
                        self.pairingPiP.update(
                            headline: "Connection dropped",
                            bigText: "",
                            detail: "Tap Pair with NovaForge again "
                                + "in Settings for a new code")
                        self.logs.log("pair: dropped; waiting for "
                            + "retry tap in Settings")
                    case .wrongCode(let triesLeft):
                        self.pairingCode = ""
                        self.pairingStatus =
                            "Wrong code — \(triesLeft) tries left"
                        self.pairingPiP.update(
                            headline: "Wrong code", bigText: "",
                            detail: "\(triesLeft) tries left — tap "
                                + "Pair with NovaForge again for a "
                                + "new code")
                    case .paired(let name):
                        self.logs.log("pair: paired event in UI")
                        self.pairingStatus = "Paired with \(name)"
                        self.pairingPiP.update(
                            headline: "NovaForge",
                            bigText: "Paired \u{2713}",
                            detail: name)
                    }
                }
            }
            await MainActor.run {
                pairingRecord = record
                pairedDeviceName = record.peer.name.isEmpty
                    ? "Paired device" : record.peer.name
                isPairing = false
                pairingCode = ""
                pairingStatus = "Paired with \(pairedDeviceName)"
            }
            logs.log("pair: UI updated after pairing")
            pairingPiP.stop(after: 5)
            KeepAlive.shared.stop()
            logs.log("pair: paired with \(record.peer.name)")
        } catch {
            await MainActor.run {
                isPairing = false
                pairingCode = ""
                pairingStatus = "\(error)"
            }
            pairingPiP.update(
                headline: "NovaForge", bigText: "Failed",
                detail: String("\(error)".prefix(70)))
            pairingPiP.stop(after: 5)
            KeepAlive.shared.stop()
            logs.log("pair: \(error)")
            throw error
        }
    }

    public func cancelPairing() {
        pairingRunner?.cancel()
    }

    public func forgetPairing() {
        disconnectDevice()
        PairingRecord.delete()
        pairingRecord = nil
        pairedDeviceName = ""
        pairingStatus = ""
        logs.log("pair: pairing record deleted")
    }

    /// The pairing record as a shareable pairing.plist file.
    public func exportPairingFile() throws -> URL {
        guard let record = pairingRecord ?? PairingRecord.load() else {
            throw Phase2Error("Not paired yet. Pair first.")
        }
        let url = NovaForgePaths.exports
            .appendingPathComponent("pairing.plist")
        try NovaForgePaths.writePrivate(try record.toXML(), to: url)
        return url
    }

    /// Ask for notification permission early (Pair screen appears,
    /// and again at pairing start) and remember a denial so the UI
    /// can warn. Notifications are only the backup code display;
    /// Picture in Picture is the primary one.
    public func preparePairingNotifications() {
        requestNotificationPermission()
    }

    private func requestNotificationPermission() {
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { [weak self] settings in
            switch settings.authorizationStatus {
            case .notDetermined:
                center.requestAuthorization(
                    options: [.alert, .sound]) { granted, _ in
                    DispatchQueue.main.async {
                        self?.notificationsDenied = !granted
                    }
                }
            case .denied:
                DispatchQueue.main.async {
                    self?.notificationsDenied = true
                }
            default:
                DispatchQueue.main.async {
                    self?.notificationsDenied = false
                }
            }
        }
    }

    /// The code as a notification, so it is visible while the user is
    /// in Settings entering it.
    private func postPairingCodeNotification(_ code: String) {
        let content = UNMutableNotificationContent()
        content.title = "NovaForge pairing code"
        content.body = "Enter \(code) in Settings → Developer Mode"
        content.sound = .default
        let request = UNNotificationRequest(
            identifier: "novaforge-pairing-code",
            content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { _ in }
    }

    // MARK: - Device connection

    /// The live device session, opened once and reused. Starts the
    /// WireGuard loopback server first; the user must also switch the
    /// tunnel on in the WireGuard app.
    public func connectDevice() async throws -> DeviceSession {
        if let session = deviceSession, session.isConnected {
            return session
        }
        guard let record = pairingRecord ?? PairingRecord.load() else {
            throw Phase2Error(
                "Not paired yet. Pair this device first "
                + "(Home → Pair Device).")
        }
        if !wgLoop.isRunning {
            _ = wgLoop.start()
            if let error = wgLoop.lastError {
                logs.log("wg: \(error)")
            }
        }
        await MainActor.run {
            deviceStatus = "Connecting through the WireGuard tunnel…"
            busyMessage = deviceStatus
        }
        let session = DeviceSession(record: record)
        do {
            try await session.connect()
        } catch {
            await MainActor.run {
                deviceConnected = false
                deviceStatus = "Not connected"
            }
            logs.log("device: connect failed: \(error)")
            throw Phase2Error(
                "Could not connect to the phone: \(error)\n\n"
                + "Check: WireGuard tunnel ON, Wi-Fi ON, Developer "
                + "Mode ON. If it still fails, turn Mobile Data OFF "
                + "from Control Center, tap Connect again, and turn "
                + "Mobile Data back ON once connected.")
        }
        await MainActor.run {
            deviceSession = session
            deviceConnected = true
            deviceStatus = "Connected to \(session.deviceName.isEmpty ? "this iPhone" : session.deviceName)"
            if !session.deviceName.isEmpty {
                pairedDeviceName = session.deviceName
            }
        }
        logs.log("device: connected (\(session.deviceName), "
                 + "services: \(session.serviceNames.count))")
        return session
    }

    public func disconnectDevice() {
        deviceSession?.close()
        deviceSession = nil
        deviceConnected = false
        deviceStatus = "Not connected"
    }

    public func loadInstalledApps() async throws {
        let session = try await connectDevice()
        let apps = try await session.installedApps()
        await MainActor.run { installedApps = apps }
        logs.log("device: \(apps.count) installed app(s)")
    }

    // MARK: - Signed-apps registry (signed-apps.json)

    public func signedRegistry() -> [String: [String: Any]] {
        let url = NovaForgePaths.file("signed-apps.json")
        guard let data = try? Data(contentsOf: url),
              let object = try? JSONSerialization.jsonObject(with: data),
              let dict = object as? [String: [String: Any]]
        else { return [:] }
        return dict
    }

    private func registryAdd(_ items: [String: [String: Any]]) {
        var registry = signedRegistry()
        for (key, value) in items { registry[key] = value }
        if let data = try? JSONSerialization.data(
            withJSONObject: registry, options: [.prettyPrinted, .sortedKeys]) {
            try? NovaForgePaths.writePrivate(
                data, to: NovaForgePaths.file("signed-apps.json"))
        }
    }

    // MARK: - Certificate (with the certificates-full path)

    /// The team's signing certificate, creating one when needed. When
    /// Apple says the team already holds the maximum, the certificate
    /// list is loaded into `certSummaries` for the UI to offer a
    /// revoke, and an honest error is thrown.
    public func signingCertificate(
        portal: PortalClient, teamID: String) async throws -> DevCert {
        do {
            return try await portal.certificate(teamID: teamID)
        } catch let error as PortalError {
            let text = error.message.lowercased()
            let full = error.code == PortalClient.certsFull
                || text.contains("maximum")
                || text.contains("already have")
            guard full else { throw error }
            let list = (try? await portal.certificateList(
                teamID: teamID)) ?? []
            await MainActor.run { certSummaries = list }
            throw Phase2Error(
                "Your Apple ID already has the maximum number of "
                + "certificates. Revoke one below to make room — apps "
                + "signed with a revoked certificate stop opening "
                + "until they are signed again.")
        }
    }

    public func revokeCertificate(serial: String) async throws {
        if teams.isEmpty { try await loadTeams() }
        guard !selectedTeamID.isEmpty else {
            throw Phase2Error("No developer team selected.")
        }
        let portal = try await ensurePortal()
        try await portal.revoke(teamID: selectedTeamID, serial: serial)
        logs.log("portal: revoked certificate \(Masking.maskText(serial))")
        await MainActor.run {
            certSummaries = certSummaries.filter { $0.serial != serial }
        }
    }

    /// NovaForge-Certificate.p12 for other tools; the password is the
    /// certificate's machine id, as in the original.
    public func exportCertificateP12() async throws -> (url: URL, password: String) {
        if teams.isEmpty { try await loadTeams() }
        guard !selectedTeamID.isEmpty else {
            throw Phase2Error("No developer team selected.")
        }
        let portal = try await ensurePortal()
        let cert = try await signingCertificate(
            portal: portal, teamID: selectedTeamID)
        guard !cert.machineID.isEmpty else {
            throw Phase2Error(
                "This certificate has no machine id, so it cannot "
                + "be exported as a .p12.")
        }
        let blob = try P12.make(certDER: cert.der, key: cert.key,
                                password: cert.machineID,
                                name: "NovaForge")
        let url = NovaForgePaths.exports
            .appendingPathComponent("NovaForge-Certificate.p12")
        try NovaForgePaths.writePrivate(blob, to: url)
        logs.log("portal: exported NovaForge-Certificate.p12")
        return (url, cert.machineID)
    }

    // MARK: - Sign & install

    /// Signs the IPA with this Apple ID and, when `options.install`,
    /// installs it on the paired device. Returns the signed IPA file
    /// (kept in exports either way, so it can be shared/saved).
    public func signIPA(at url: URL,
                        options: SignOptions) async throws -> URL {
        await MainActor.run {
            isBusy = true
            busyMessage = "Preparing to sign"
        }
        do {
            let signed = try await signFlow(url: url, options: options)
            await MainActor.run {
                isBusy = false
                busyMessage = ""
                signedIPAURL = signed
            }
            return signed
        } catch {
            await MainActor.run {
                isBusy = false
                busyMessage = ""
            }
            logs.log("sign: \(error)")
            throw error
        }
    }

    private func progress(_ message: String) {
        DispatchQueue.main.async {
            self.busyMessage = message
            self.statusMessage = message
        }
        logs.log("sign: \(message)")
    }

    private func signFlow(url: URL, options: SignOptions) async throws -> URL {
        guard isSignedIn else {
            throw Phase2Error(
                "Sign in with your Apple ID first "
                + "(Home → Apple ID Account).")
        }
        var session: DeviceSession?
        if options.install {
            progress("Connecting to the phone")
            session = try await connectDevice()
        }
        if teams.isEmpty { try await loadTeams() }
        guard let team = selectedTeam else {
            throw Phase2Error("No developer team on this account.")
        }
        let portal = try await ensurePortal()

        // Register this device with the team so profiles include it.
        let udid = session?.udid ?? pairingRecord?.peer.udid ?? ""
        let deviceName = session?.deviceName
            ?? pairingRecord?.peer.name ?? "iPhone"
        if !udid.isEmpty {
            progress("Registering this device with the team")
            try await portal.ensureDevice(
                teamID: team.id, udid: udid,
                name: deviceName.isEmpty ? "iPhone" : deviceName)
        } else if options.install {
            throw Phase2Error(
                "The pairing record has no device UDID; pair again.")
        }

        progress("Getting the signing certificate")
        let cert = try await signingCertificate(
            portal: portal, teamID: team.id)

        progress("Reading \(url.lastPathComponent)")
        let bundles = try IPASigner.bundles(inIPAAt: url)
        guard let main = bundles.first else {
            throw Phase2Error("No app found in this IPA.")
        }

        // Increased memory: the setting, or the app asks for it.
        var wantRAM = options.increasedMemory
        if !wantRAM {
            let original = (try? IPASigner.originalEntitlements(
                inIPAAt: url)) ?? [:]
            let ramKeys = [
                "com.apple.developer.kernel.increased-memory-limit",
                "com.apple.developer.kernel.extended-virtual-addressing",
            ]
            wantRAM = ramKeys.contains { key in
                (original[key] as? Bool) == true
            }
            if wantRAM {
                logs.log("sign: the app asks for more memory; enabling")
            }
        }

        // Assign an App ID to every app/extension bundle.
        progress("Assigning App IDs")
        var existing = try await portal.appIDs(teamID: team.id)
        func getOrCreate(_ identifier: String,
                         _ name: String) async throws -> PortalAppID {
            if let found = existing.first(
                where: { $0.identifier == identifier }) {
                return found
            }
            let created = try await portal.addAppID(
                teamID: team.id, identifier: identifier, name: name)
            existing.append(created)
            return created
        }

        let mainApp: PortalAppID
        if !options.reuseIdentifier.isEmpty {
            guard let found = existing.first(
                where: { $0.identifier == options.reuseIdentifier })
            else {
                throw Phase2Error(
                    "App ID \(options.reuseIdentifier) is not on "
                    + "this team any more.")
            }
            mainApp = found
        } else {
            let wanted = IPASigner.defaultBundleID(
                original: main.bundleID, teamID: team.id)
            do {
                mainApp = try await getOrCreate(wanted, main.name)
            } catch {
                throw Phase2Error(
                    "Could not create App ID \(wanted): \(error)\n\n"
                    + "Free teams hold 10 App IDs. Turn on \"Reuse an "
                    + "existing App ID\" and pick one, or delete an "
                    + "old App ID (Home → App IDs).")
            }
        }
        let mainNew = mainApp.identifier
        logs.log("sign: App ID for \(main.name): \(mainNew)")

        var assigned: [String: PortalAppID] = [main.bundleID: mainApp]
        let removeExtensions = options.removeExtensions
        for bundle in bundles.dropFirst() {
            if bundle.kind == .framework { continue }
            if removeExtensions && bundle.isExtension { continue }
            let childID = IPASigner.childBundleID(
                mainOld: main.bundleID, mainNew: mainNew,
                bundleID: bundle.bundleID)
            do {
                assigned[bundle.bundleID] =
                    try await getOrCreate(childID, bundle.name)
            } catch {
                if bundle.isExtension {
                    throw Phase2Error(
                        "Could not create App ID \(childID) for the "
                        + "extension \(bundle.name): \(error)\n\n"
                        + "Turn on \"Remove app extensions\" to sign "
                        + "without extensions (the app runs without "
                        + "them), or free an App ID slot.")
                }
                throw error
            }
        }

        // Clash: another app already installed on this App ID.
        if let session = session, !options.allowReplace {
            if let clash = (try? await session.installedApps())?
                .first(where: { $0.bundleID == mainNew }),
               clash.name != main.name {
                throw SignClashError(existingName: clash.name,
                                     bundleID: mainNew)
            }
        }

        if wantRAM {
            do {
                try await portal.addIncreasedMemory(
                    teamID: team.id, app: mainApp)
                logs.log("sign: Increased Memory Limit enabled")
            } catch {
                logs.log("sign: increased memory not enabled: \(error)")
            }
        }

        // Profiles + entitlements per bundle.
        progress("Downloading provisioning profiles")
        var assignments: [String: BundleAssignment] = [:]
        for bundle in bundles {
            guard let appID = assigned[bundle.bundleID] else { continue }
            let profile = try await portal.profile(
                teamID: team.id, app: appID)
            var entitlements = (try? IPASigner.profileEntitlements(
                profile)) ?? [:]
            entitlements["application-identifier"] =
                "\(team.id).\(appID.identifier)"
            entitlements["com.apple.developer.team-identifier"] = team.id
            assignments[bundle.bundleID] = BundleAssignment(
                newBundleID: appID.identifier, profile: profile,
                entitlements: entitlements)
        }

        let identity = SigningIdentity(
            certDER: cert.der, key: cert.key, teamID: team.id)
        let baseName = url.deletingPathExtension().lastPathComponent
        let output = NovaForgePaths.exports
            .appendingPathComponent(baseName + "-signed.ipa")
        try? FileManager.default.removeItem(at: output)

        progress("Signing \(url.lastPathComponent) on-device")
        let report: (String) -> Void = { [weak self] message in
            self?.progress(message)
        }
        try await runBlockingSign {
            try IPASigner.sign(
                ipaAt: url, outputURL: output, identity: identity,
                assignments: assignments,
                removeExtensions: removeExtensions, progress: report)
        }
        let checks = (try? IPASigner.verify(ipaAt: output)) ?? []
        for line in checks { logs.log("sign: verify: \(line)") }

        let kids = assigned.values.map { $0.identifier }
            .filter { $0 != mainNew }.sorted()
        var items: [String: [String: Any]] = [:]
        for (oldID, appID) in assigned {
            var entry: [String: Any] = [
                "name": oldID == main.bundleID ? main.name : appID.identifier,
                "ram": wantRAM && oldID == main.bundleID,
            ]
            if oldID == main.bundleID { entry["kids"] = kids }
            items[appID.identifier] = entry
        }
        registryAdd(items)

        if options.install {
            var live = session
            if live == nil || live?.isConnected == false {
                progress("Reconnecting to the phone")
                live = try await connectDevice()
            }
            guard let live = live else {
                throw Phase2Error("No device session for install.")
            }
            progress("Uploading & installing")
            try await live.installIPA(at: output) { [weak self] message in
                self?.progress(message)
            }
            await MainActor.run {
                statusMessage = "\(main.name) installed"
            }
            logs.log("sign: \(main.name) installed (App ID \(mainNew))")
        } else {
            await MainActor.run {
                statusMessage = "\(main.name) signed"
            }
            logs.log("sign: \(main.name) signed to \(output.lastPathComponent)")
        }
        return output
    }

    private func runBlockingSign(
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

    /// Installs a fresh 7-day profile for every installed app whose
    /// App ID belongs to this team (no re-signing, data is kept).
    /// Returns a human-readable summary.
    public func refreshProfiles() async throws -> String {
        await MainActor.run {
            isBusy = true
            busyMessage = "Refreshing profiles"
        }
        do {
            let summary = try await refreshFlow()
            await MainActor.run {
                isBusy = false
                busyMessage = ""
                statusMessage = summary
            }
            return summary
        } catch {
            await MainActor.run {
                isBusy = false
                busyMessage = ""
            }
            logs.log("refresh: \(error)")
            throw error
        }
    }

    private func refreshFlow() async throws -> String {
        guard isSignedIn else {
            throw Phase2Error("Sign in with your Apple ID first.")
        }
        progress("Connecting to the phone")
        var session = try await connectDevice()
        if teams.isEmpty { try await loadTeams() }
        guard let team = selectedTeam else {
            throw Phase2Error("No developer team on this account.")
        }
        let portal = try await ensurePortal()
        if !session.udid.isEmpty {
            try await portal.ensureDevice(
                teamID: team.id, udid: session.udid,
                name: session.deviceName.isEmpty
                    ? "iPhone" : session.deviceName)
        }
        // The signing certificate must still exist.
        _ = try await signingCertificate(portal: portal, teamID: team.id)

        var ids: [String: PortalAppID] = [:]
        for app in try await portal.appIDs(teamID: team.id) {
            ids[app.identifier] = app
        }
        let known = signedRegistry()
        let installed = try await session.installedApps()
        await MainActor.run { installedApps = installed }
        let mine = installed.filter { app in
            ids[app.bundleID] != nil
                || app.bundleID.hasSuffix("." + team.id)
                || known[app.bundleID] != nil
        }
        if mine.isEmpty {
            return "None of the installed apps was signed with this "
                + "Apple ID. Sign one first (Sign tab)."
        }

        let before = await phoneProfileExpiry(session: session)
        var done = 0
        var failures: [String] = []
        for app in mine {
            let kids = (known[app.bundleID]?["kids"] as? [String]) ?? []
            let related = ([app.bundleID] + kids)
                .sorted(by: { $0.count < $1.count })
            for identifier in related {
                do {
                    if !session.isConnected {
                        session = try await connectDevice()
                    }
                    let ram = (known[identifier]?["ram"] as? Bool) ?? false
                    var appID = ids[identifier]
                    if appID == nil {
                        // Apple removes free App IDs after 7 days:
                        // make it again with the same bundle id.
                        let name = (known[identifier]?["name"] as? String)
                            ?? app.name
                        appID = try await portal.addAppID(
                            teamID: team.id, identifier: identifier,
                            name: name)
                        ids[identifier] = appID
                        logs.log("refresh: App ID re-created: \(identifier)")
                        if ram {
                            try? await portal.addIncreasedMemory(
                                teamID: team.id, app: appID!)
                        }
                    } else {
                        appID = try await renewAppID(
                            portal: portal, teamID: team.id,
                            app: appID!, wantRAM: ram)
                        ids[identifier] = appID
                    }
                    guard let finalID = appID else { continue }
                    let profile = try await portal.profile(
                        teamID: team.id, app: finalID)
                    try await session.installProfile(profile)
                    done += 1
                    progress("Refreshed \(identifier)")
                } catch {
                    failures.append("\(identifier): \(error)")
                    logs.log("refresh: failed \(identifier): \(error)")
                }
            }
        }
        let after = await phoneProfileExpiry(session: session)
        for app in mine {
            let old = before[app.bundleID] ?? 0
            let new = after[app.bundleID] ?? 0
            if new > old + 60 {
                logs.log("refresh: confirmed \(app.name): profile now "
                         + "ends \(Date(timeIntervalSince1970: new))")
            } else if new > 0 {
                logs.log("refresh: warning \(app.name): phone still "
                         + "shows profile ending "
                         + "\(Date(timeIntervalSince1970: new))")
            }
        }
        var summary = "\(done) profile(s) installed. "
            + "Next refresh within 6 days."
        if !failures.isEmpty {
            summary += " Failures: " + failures.joined(separator: "; ")
        }
        return summary
    }

    /// Latest profile expiry per bundle id on the phone (unix seconds).
    private func phoneProfileExpiry(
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

    /// Fresh 7 days for an App ID: harmless update first; if Apple
    /// keeps the old end date, delete and re-create the same id.
    private func renewAppID(portal: PortalClient, teamID: String,
                            app: PortalAppID,
                            wantRAM: Bool) async throws -> PortalAppID {
        let now = Date().timeIntervalSince1970
        if app.expires == 0 || app.expires - now > 6.5 * 86400 {
            return app
        }
        do {
            _ = try await portal.touchAppID(teamID: teamID, app: app)
            let list = try await portal.appIDs(teamID: teamID)
            if let fresh = list.first(
                where: { $0.identifier == app.identifier }),
               fresh.expires > app.expires + 3600 {
                return fresh
            }
        } catch {
            logs.log("refresh: App ID update: \(error)")
        }
        try await portal.deleteAppID(teamID: teamID, app: app)
        let created = try await portal.addAppID(
            teamID: teamID, identifier: app.identifier, name: app.name)
        if wantRAM {
            try? await portal.addIncreasedMemory(
                teamID: teamID, app: created)
        }
        return created
    }
}
