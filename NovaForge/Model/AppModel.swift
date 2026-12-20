import SwiftUI
import UIKit

enum LogLevel { case info, ok, warn, bad }
struct LogLine: Identifiable { let id = UUID(); let level: LogLevel; let text: String; let date = Date() }
enum TaskStatus { case idle, running, done, failed }

@MainActor
final class AppModel: ObservableObject {
    @Published var status: TaskStatus = .idle
    @Published var message = "Ready"
    @Published var progress: Double = 0
    @Published var log: [LogLine] = []
    @Published var apps: [InstalledApp] = []
    @Published var appIDs: [AppIDInfo] = []
    /// True once App IDs have been loaded by the user (Load App
    /// IDs, or choosing one to reuse). Never loaded automatically.
    @Published var appIDsLoaded = false
    @Published var tunnelConnected = false
    @Published var deviceConnected = false
    /// True while the automatic phone link is trying to connect.
    @Published var autoLinking = false
    /// True after Apple refuses a new development certificate because
    /// the team already holds the maximum (code 7460): another
    /// tool's certificate is blocking NovaForge.
    @Published var certificatesFull = false
    /// Drives the automatic revoke prompt in RootView. It appears
    /// by itself on code 7460; there is no revoke button in the UI.
    @Published var showRevokePrompt = false
    /// Password of the last exported .p12 (the certificate's
    /// machine id), shown in the LiveContainer card with a
    /// Copy button like the Python UI. Set after a successful
    /// Save .p12 or Add to LiveContainer export.
    @Published var p12Password: String?
    let pairing = PairingService()
    let apple = AppleLoginService()
    let engine = DeviceEngine()

    var busy: Bool { status == .running }

    private var sink: LogSink {
        { [weak self] level, text in Task { @MainActor in self?.append(level, text) } }
    }
    private var prog: Progress {
        { [weak self] f, m in Task { @MainActor in self?.progress = f; self?.message = m } }
    }
    private func append(_ l: LogLevel, _ t: String) {
        log.append(.init(level: l, text: t))
        Diagnostics.logDevice(t)
    }

    private func run(_ label: String, _ work: @escaping () async throws -> Void) {
        guard !busy else { return }
        status = .running; message = label; progress = 0
        // Keep the screen awake while connecting/signing/installing:
        // auto-lock would suspend the app and stall the tunnel server.
        UIApplication.shared.isIdleTimerDisabled = true
        Task {
            // Never race the automatic phone link: both would open
            // a device session at the same time.
            while autoLinking {
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
            do { try await work(); status = .done; message = "Done"; progress = 1 }
            catch {
                let text = errorText(error)
                status = .failed; message = text
                append(.bad, "Error: \(text)")
                if text.contains("7460") {
                    certificatesFull = true
                    showRevokePrompt = true
                }
            }
            UIApplication.shared.isIdleTimerDisabled = false
            refreshTunnelStatus()
            if deviceConnected { stopLinkKeepAlive() }
        }
    }

    /// NovaForge tunnel heuristic (addressing/route only; the real
    /// proof is Connect to Phone / Scan succeeding).
    func refreshTunnelStatus() {
        let result = TunnelStatus.check()
        if tunnelConnected != result.connected {
            tunnelConnected = result.connected
            Diagnostics.logDevice(
                "tunnel: \(result.connected ? "connected" : "not connected") (\(result.detail))")
        }
        deviceConnected = engine.isConnected
        if linkPending {
            // Hold keep-alive from the moment the link is
            // pending (launch included), so the loopback
            // server is already answering when the user
            // leaves for the WireGuard app and turns the
            // tunnel on — handshake done before they return.
            startLinkKeepAlive()
            if isForeground { startAutoLink() }
        }
    }

    // MARK: - Automatic phone link

    private var autoLinkTask: Task<Void, Never>?
    private var keepAliveTask: Task<Void, Never>?
    private var linkKeepAliveActive = false
    private var isForeground = true
    /// When the current link wait began (launch/foreground),
    /// for timing lines in Diagnostics.
    private var linkWaitStart = Date()

    var signedIn: Bool {
        if case .signedIn = apple.phase { return true }
        return false
    }

    /// Paired and signed in but not linked yet: the state where
    /// the phone link should happen by itself.
    private var linkPending: Bool {
        pairing.record != nil && signedIn && !deviceConnected
            && !engine.isConnected
    }

    func appLaunched() {
        linkWaitStart = Date()
        engine.ensureTunnelServer()
        if linkPending { startLinkKeepAlive() }
        refreshTunnelStatus()
        if linkPending { startAutoLink() }
    }

    func appBecameActive() {
        isForeground = true
        linkWaitStart = Date()
        // Rebind proactively if the receive loop died while
        // backgrounded, then attempt the link right away.
        engine.ensureTunnelServer()
        if linkPending { startLinkKeepAlive() }
        refreshTunnelStatus()
        // If the retry loop is only sleeping between attempts,
        // restart it so this foreground return tries now, not
        // after the remaining sleep. An attempt already in
        // flight is left alone (no double device sessions).
        if linkPending && !autoLinking {
            autoLinkTask?.cancel()
            autoLinkTask = nil
            startAutoLink()
        }
        Diagnostics.logDevice(
            "link: foreground, tunnel="
            + "\(tunnelConnected), linked=\(deviceConnected), "
            + "wg handshakes=\(engine.wg.handshakes), "
            + "packets=\(engine.wg.packets)")
        if linkPending { startAutoLink() }
    }

    func appWentBackground() {
        isForeground = false
        // The user is probably in the WireGuard app turning the
        // tunnel on. Stay alive (silent audio) so this app's
        // loopback server can answer the handshake; bounded to
        // 10 minutes in startLinkKeepAlive.
        if linkPending { startLinkKeepAlive() }
    }

    /// Retries connecting while in the foreground until linked.
    /// Attempts only start once the tunnel is detected, so a
    /// tunnel that is still off does not produce error noise;
    /// the manual Connect button stays available throughout.
    private func startAutoLink() {
        guard autoLinkTask == nil else { return }
        autoLinkTask = Task { [weak self] in
            var attempt = 0
            while let self, !Task.isCancelled {
                if self.deviceConnected || self.engine.isConnected {
                    self.deviceConnected = true
                    self.stopLinkKeepAlive()
                    break
                }
                if !self.linkPending { break }
                self.refreshTunnelStatus()
                // Tunnel interface up but no handshake yet can
                // mean the receive loop died across a
                // suspend/data toggle: re-ensure listening on
                // every retry, not only at launch/foreground.
                if self.tunnelConnected
                    && self.engine.wg.handshakes == 0 {
                    self.engine.ensureTunnelServer()
                }
                if self.tunnelConnected && !self.busy
                    && !self.pairing.isRunning
                    && (self.isForeground
                        || self.linkKeepAliveActive) {
                    attempt += 1
                    self.autoLinking = true
                    Diagnostics.logDevice(
                        "link: automatic connect attempt \(attempt)")
                    do {
                        let session = try await self.engine.connect(
                            record: self.pairing.record)
                        self.deviceConnected = true
                        Diagnostics.logDevice(
                            "link: linked in "
                            + String(format: "%.1f",
                                     Date().timeIntervalSince(
                                         self.linkWaitStart))
                            + "s after launch/foreground, "
                            + "attempt \(attempt), wg handshakes="
                            + "\(self.engine.wg.handshakes)")
                        self.append(.ok, "Connected to "
                            + "\(session.deviceName.isEmpty ? "this iPhone" : session.deviceName)"
                            + " (\(session.serviceNames.count) services)")
                        self.stopLinkKeepAlive()
                        break
                    } catch {
                        Diagnostics.logDevice(
                            "link: automatic connect failed: "
                            + errorText(error))
                    }
                    self.autoLinking = false
                }
                // Fast first retries so the link lands on the
                // first try back in the app: poll quickly
                // while the tunnel is not detected yet, then
                // 1s/1s/2s/4s/8s after failed attempts (a
                // failed attempt can mean the handshake had
                // not completed a moment earlier).
                let wait: UInt64
                if attempt == 0 {
                    wait = 500_000_000
                } else {
                    switch attempt {
                    case 1, 2: wait = 1_000_000_000
                    case 3: wait = 2_000_000_000
                    case 4: wait = 4_000_000_000
                    case 5: wait = 8_000_000_000
                    default: wait = 12_000_000_000
                    }
                }
                try? await Task.sleep(nanoseconds: wait)
            }
            self?.autoLinking = false
            self?.autoLinkTask = nil
        }
    }

    /// Holds the silent-audio keep-alive while the phone link is
    /// pending (at most 10 minutes) so the WireGuard handshake
    /// is answered while NovaForge is backgrounded. Never stops
    /// the keep-alive while pairing is using it.
    private func startLinkKeepAlive() {
        guard !linkKeepAliveActive, !pairing.isRunning else { return }
        linkKeepAliveActive = true
        KeepAlive.shared.start()
        Diagnostics.logDevice(
            "link: keep-alive on while phone link is pending")
        keepAliveTask?.cancel()
        keepAliveTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 600_000_000_000)
            guard let self, !Task.isCancelled else { return }
            Diagnostics.logDevice(
                "link: keep-alive timed out after 10 minutes")
            self.stopLinkKeepAlive()
        }
    }

    private func stopLinkKeepAlive() {
        guard linkKeepAliveActive else { return }
        linkKeepAliveActive = false
        keepAliveTask?.cancel()
        keepAliveTask = nil
        if !pairing.isRunning {
            KeepAlive.shared.stop()
            Diagnostics.logDevice("link: keep-alive off")
        }
    }

    func connectPhone() {
        run("Connecting to the phone") { [self] in
            let session = try await engine.connect(record: pairing.record)
            append(.ok, "Connected to \(session.deviceName.isEmpty ? "this iPhone" : session.deviceName) (\(session.serviceNames.count) services)")
        }
    }

    func scanApps() {
        run("Scanning") { [self] in
            apps = withIcons(try await engine.scanApps(
                record: pairing.record, log: sink))
        }
    }

    func loadAppIDs() {
        run("Loading App IDs") { [self] in
            let portal = try await apple.portal()
            let team = try await apple.team(portal)
            append(.info, "Team: \(team.name) (\(team.free ? "free" : "paid"))")
            let ids = try await portal.appIds(team: team.id)
            let now = Date().timeIntervalSince1970
            appIDs = ids.map { a in
                let days = a.expires > 0 ? max(0, Int(((Double(a.expires) - now) / 86400).rounded(.up))) : -1
                return AppIDInfo(
                    name: a.name, bundleID: a.identifier,
                    daysLeft: days,
                    iconData: appIDIcon(name: a.name,
                                        ident: a.identifier))
            }
            appIDsLoaded = true
            append(.ok, "\(ids.count) App ID(s)" + (team.free ? " of \(Portal.freeAppIDs) allowed" : ""))
        }
    }

    /// Revokes every development certificate on the team, then creates
    /// NovaForge's own. Only ever called after the user confirms the
    /// automatic prompt: apps signed with the revoked certificates
    /// will stop working until they are re-signed.
    func revokeCertificates() {
        run("Revoking certificates") { [self] in
            let portal = try await apple.portal()
            let team = try await apple.team(portal)
            let certs = try await portal.certificates(team: team.id)
            let serials = certs.compactMap { c -> String? in
                let serial = (c["serialNumber"] as? String)
                    ?? (c["serialNum"] as? String) ?? ""
                return serial.isEmpty ? nil : serial
            }
            if serials.isEmpty {
                append(.warn, "Apple lists no development certificates to revoke")
            }
            for serial in serials {
                try await portal.revoke(team: team.id, serial: serial)
                append(.info, "Revoked certificate \(serial.prefix(12))")
            }
            certificatesFull = false
            showRevokePrompt = false
            let cert = try await portal.certificate(team: team.id)
            let info = try? DER.certInfo(cert.der)
            let exp = info.map { Date(timeIntervalSince1970: TimeInterval($0.notAfter)).formatted(date: .abbreviated, time: .omitted) } ?? "?"
            append(.ok, "Development certificate ready: serial \(cert.serial.prefix(12)), expires \(exp)")
        }
    }

    func sign(_ ipa: URL, _ o: SignOptions) {
        cacheIcon(fromIPA: ipa)
        run("Signing") { [self] in
            try await engine.signAndInstall(
                ipa: ipa, options: o, apple: apple,
                record: pairing.record, log: sink, progress: prog)
            // Signing worked, so the certificate in use is
            // NovaForge's own: no revoke prompt from here on.
            certificatesFull = false
            showRevokePrompt = false
        }
    }

    func refresh(_ a: InstalledApp) {
        run("Refreshing") { [self] in
            try await engine.refresh(
                ident: a.ident, apple: apple,
                record: pairing.record, log: sink, progress: prog)
            apps = withIcons(try await engine.scanApps(
                record: pairing.record, log: sink))
        }
    }

    func refreshAll() {
        run("Refreshing profiles") { [self] in
            let summary = try await engine.refreshAll(
                apple: apple, record: pairing.record,
                log: sink, progress: prog)
            append(.ok, summary)
            apps = withIcons(try await engine.scanApps(
                record: pairing.record, log: sink))
        }
    }

    func jit(_ a: InstalledApp, script: JITScript? = nil) {
        run("Enabling JIT for \(a.name)") { [self] in
            try await engine.enableJIT(app: a, script: script,
                                        record: pairing.record,
                                        log: sink, progress: prog)
        }
    }

    // MARK: - LiveContainer / certificate export

    /// One tap sends the certificate straight into LiveContainer:
    /// livecontainer://certificate?cert=<base64 p12>&password=<id>,
    /// the URL SideStore/AltStore send it. No file, no password
    /// typing. Honest message when LiveContainer does not open.
    func addToLiveContainer() {
        run("Sending certificate to LiveContainer") { [self] in
            let exported = try await engine.exportCertificate(apple: apple)
            certificatesFull = false
            showRevokePrompt = false
            p12Password = exported.password
            var components = URLComponents()
            components.scheme = "livecontainer"
            components.host = "certificate"
            components.queryItems = [
                URLQueryItem(name: "cert",
                             value: exported.p12.base64EncodedString()),
                URLQueryItem(name: "password",
                             value: exported.password),
            ]
            guard let url = components.url else {
                throw EngineError.message(
                    "Could not build the LiveContainer link.")
            }
            let opened = await withCheckedContinuation { continuation in
                UIApplication.shared.open(url, options: [:]) { ok in
                    continuation.resume(returning: ok)
                }
            }
            if opened {
                append(.ok, "Certificate sent. LiveContainer opens "
                    + "and imports it.")
            } else {
                throw EngineError.message(
                    "LiveContainer did not open. Check that "
                    + "LiveContainer is installed, or use "
                    + "\"Save .p12 to Files\" instead.")
            }
        }
    }

    /// Writes NovaForge-Certificate.p12 and offers it in the share
    /// sheet (Save to Files). Password = the certificate's
    /// machine id, shown in the log for manual import.
    func saveP12ToFiles() {
        run("Exporting certificate") { [self] in
            let exported = try await engine.exportCertificate(apple: apple)
            certificatesFull = false
            showRevokePrompt = false
            let file = NovaForgePaths.exports
                .appendingPathComponent("NovaForge-Certificate.p12")
            try exported.p12.write(to: file, options: [.atomic])
            p12Password = exported.password
            append(.ok, "Certificate saved as "
                + "NovaForge-Certificate.p12. Password: "
                + exported.password)
            append(.info, "In LiveContainer: Settings > Import "
                + "Certificate, then pick that file.")
            shareFile(file)
        }
    }

    /// Offers the saved pairing.plist in the share sheet.
    func savePairingToFiles() {
        guard let file = pairing.pairingFile else {
            status = .failed
            message = "No pairing file yet. Pair this iPhone first "
                + "(step 1)."
            append(.bad, message)
            return
        }
        shareFile(file)
    }

    /// Presents the system share sheet for a file (Save to Files
    /// lives there), like the Python share-to-Files step.
    private func shareFile(_ file: URL) {
        let scenes = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
        let window = scenes.flatMap { $0.windows }
            .first { $0.isKeyWindow }
        guard let root = window?.rootViewController else { return }
        var top = root
        while let presented = top.presentedViewController {
            top = presented
        }
        let sheet = UIActivityViewController(
            activityItems: [file], applicationActivities: nil)
        sheet.popoverPresentationController?.sourceView = top.view
        sheet.popoverPresentationController?.sourceRect =
            CGRect(x: top.view.bounds.midX, y: top.view.bounds.midY,
                   width: 1, height: 1)
        top.present(sheet, animated: true)
    }

    // MARK: - App icon cache

    /// Icons come from the IPAs NovaForge signs (installation_proxy
    /// does not hand out icon data). Cached on disk by app name and
    /// bundle id so scanned apps show their real icon later.
    private nonisolated var iconCacheDir: URL {
        let dir = NovaForgePaths.home
            .appendingPathComponent("icon-cache", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        return dir
    }

    private nonisolated func iconFile(_ key: String) -> URL {
        let safe = key.lowercased().map { c -> Character in
            c.isLetter || c.isNumber || c == "." || c == "-"
                ? c : "-"
        }
        return iconCacheDir
            .appendingPathComponent(String(safe) + ".png")
    }

    func cacheIcon(fromIPA url: URL) {
        // Reading a large IPA must not stall the UI.
        DispatchQueue.global(qos: .utility).async { [weak self] in
            self?.cacheIconBlocking(fromIPA: url)
        }
    }

    private nonisolated func cacheIconBlocking(fromIPA url: URL) {
        guard let data = IPAInspector.iconData(url: url),
              let info = try? IPAInspector.inspect(url: url)
        else { return }
        var keys: [String] = []
        if let name = info.displayName, !name.isEmpty {
            keys.append("name-" + name)
        }
        if let bundleID = info.bundleID, !bundleID.isEmpty {
            keys.append(bundleID)
        }
        for key in keys {
            try? data.write(to: iconFile(key), options: [.atomic])
        }
        if !keys.isEmpty {
            Diagnostics.logDevice(
                "icon: cached \(data.count) bytes for "
                + keys.joined(separator: ", "))
        }
    }

    private func cachedIcon(name: String, ident: String) -> Data? {
        for key in [ident, "name-" + name] {
            if let data = try? Data(contentsOf: iconFile(key)),
               !data.isEmpty {
                return data
            }
        }
        // Signed bundle ids gain a team suffix; the original id
        // (without the last component) may be what was cached.
        if let dot = ident.lastIndex(of: ".") {
            let base = String(ident[..<dot])
            if let data = try? Data(contentsOf: iconFile(base)),
               !data.isEmpty {
                return data
            }
        }
        return nil
    }

    /// Icon for an App ID row: cached IPA icon when NovaForge
    /// signed it before; NovaForge's own row gets the nebula
    /// artwork so at least it never shows a bare letter.
    private func appIDIcon(name: String, ident: String) -> Data? {
        if let data = cachedIcon(name: name, ident: ident) {
            return data
        }
        if ident.hasPrefix("com.novaforge.app") {
            return ArtStore.background("nebula")?.pngData()
        }
        return nil
    }

    private func withIcons(_ list: [InstalledApp]) -> [InstalledApp] {
        list.map { app in
            var app = app
            if app.iconData == nil {
                app.iconData = cachedIcon(name: app.name,
                                          ident: app.ident)
            }
            return app
        }
    }

    func clearLog() { log.removeAll() }
}
