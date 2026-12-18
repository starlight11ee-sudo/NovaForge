import Combine
import Foundation

/// App settings, mirroring the original `settings.json` defaults.
/// Port of: state.py (settings part)
public struct NovaForgeSettings: Codable, Equatable {
    public var theme: String = "system"          // system | light | dark
    public var oled: Bool = false
    public var increasedMemory: Bool = false
    public var removeExtensions: Bool = false
    public var setupDone: Bool = false
    public var anisette: String = ""             // "" = automatic
    public var anisetteServers: [String] = []
    public var jitScripts: [String: String] = [:]

    enum CodingKeys: String, CodingKey {
        case theme, oled, anisette
        case increasedMemory = "increased_memory"
        case removeExtensions = "remove_extensions"
        case setupDone = "setup_done"
        case anisetteServers = "anisette_servers"
        case jitScripts = "jit_scripts"
    }

    public init() {}

    // Tolerant decoding: missing keys fall back to defaults, unknown keys
    // are ignored (same spirit as the original `_merge`).
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        theme = try container.decodeIfPresent(String.self, forKey: .theme) ?? "system"
        oled = try container.decodeIfPresent(Bool.self, forKey: .oled) ?? false
        increasedMemory = try container.decodeIfPresent(Bool.self, forKey: .increasedMemory) ?? false
        removeExtensions = try container.decodeIfPresent(Bool.self, forKey: .removeExtensions) ?? false
        setupDone = try container.decodeIfPresent(Bool.self, forKey: .setupDone) ?? false
        anisette = try container.decodeIfPresent(String.self, forKey: .anisette) ?? ""
        anisetteServers = try container.decodeIfPresent([String].self, forKey: .anisetteServers) ?? []
        jitScripts = try container.decodeIfPresent([String: String].self, forKey: .jitScripts) ?? [:]
    }
}

/// Where NovaForge keeps its files (app sandbox Application Support).
public enum NovaForgePaths {
    public static var home: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory,
                                            in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = base.appendingPathComponent("NovaForge", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    public static func file(_ name: String) -> URL {
        home.appendingPathComponent(name)
    }

    public static var exports: URL {
        let dir = home.appendingPathComponent("exports", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// Atomic write with file protection (the original used
    /// write-to-temp + rename with 0600 permissions).
    /// completeUntilFirstUserAuthentication, not complete: the
    /// pairing record is saved while the user is in Settings and
    /// the app is backgrounded; a complete-protection file held
    /// open/locked at suspension is the classic 0xdead10cc kill,
    /// and complete-protection writes fail while locked.
    public static func writePrivate(_ data: Data, to url: URL) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: url, options: [
            .atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}

/// Persistent log, newest 400 lines in memory and every line
/// appended + fsynced to Application Support/NovaForge/novaforge.log
/// so a crash during pairing still leaves the last stage on disk.
/// Previous-session lines are loaded on launch (v6.1).
public final class LogStore: ObservableObject {
    @Published public private(set) var lines: [String] = []
    private let keep = 400
    private let maxFileBytes = 256 * 1024
    private let lock = NSLock()
    private var stored: [String] = []
    private var handle: FileHandle?

    private var fileURL: URL {
        NovaForgePaths.file("novaforge.log")
    }

    public init() {
        // Load the tail of the previous session, if any.
        if let data = try? Data(contentsOf: fileURL),
           let text = String(data: data, encoding: .utf8) {
            let previous = text.split(separator: "\n",
                                      omittingEmptySubsequences: true)
                .map { String($0) }
            stored = Array(previous.suffix(keep))
        }
        lines = stored
        openHandle()
        let stamp = DateFormatter()
        stamp.locale = Locale(identifier: "en_US_POSIX")
        stamp.dateFormat = "yyyy-MM-dd HH:mm:ss"
        appendLocked("---- NovaForge session started "
            + stamp.string(from: Date()) + " ----")
        lines = stored
    }

    private func openHandle() {
        let url = fileURL
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path,
                                           contents: nil)
        }
        // The handle stays open across suspension (pairing runs
        // behind Settings): keep the protection class at
        // completeUntilFirstUserAuthentication so iOS does not
        // kill us with 0xdead10cc for holding a
        // complete-protection file while suspended.
        try? FileManager.default.setAttributes(
            [.protectionKey:
                FileProtectionType.completeUntilFirstUserAuthentication],
            ofItemAtPath: url.path)
        handle = try? FileHandle(forWritingTo: url)
        _ = try? handle?.seekToEnd()
    }

    /// Append one already-formatted line to memory + disk.
    /// Caller must hold `lock` (init is single-threaded).
    private func appendLocked(_ entry: String) {
        stored.append(entry)
        if stored.count > keep {
            stored.removeFirst(stored.count - keep)
        }
        if let data = (entry + "\n").data(using: .utf8) {
            if handle == nil { openHandle() }
            try? handle?.write(contentsOf: data)
            // Flush to disk now: pairing logs are low-volume and
            // the whole point is surviving a crash mid-pair-setup.
            try? handle?.synchronize()
        }
        rotateIfNeededLocked()
    }

    private func rotateIfNeededLocked() {
        guard let attrs = try? FileManager.default
                .attributesOfItem(atPath: fileURL.path),
              let size = attrs[.size] as? NSNumber,
              size.intValue > maxFileBytes else { return }
        // Rewrite with the newest half.
        let tail = stored.suffix(keep / 2).joined(separator: "\n")
        try? handle?.close()
        handle = nil
        try? Data((tail + "\n").utf8).write(to: fileURL,
                                             options: [.atomic])
        openHandle()
    }

    private func publish(_ snapshot: [String]) {
        DispatchQueue.main.async { self.lines = snapshot }
    }

    public func log(_ text: String) {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "HH:mm:ss.SSS"
        let entry = "\(formatter.string(from: Date())) \(text)"
        lock.lock()
        appendLocked(entry)
        let snapshot = stored
        lock.unlock()
        publish(snapshot)
    }

    /// Full persisted log text (for Copy Logs after a crash).
    public func fullText() -> String {
        lock.lock()
        defer { lock.unlock() }
        if let data = try? Data(contentsOf: fileURL),
           let text = String(data: data, encoding: .utf8),
           !text.isEmpty {
            return text
        }
        return stored.joined(separator: "\n")
    }

    public func clear() {
        lock.lock()
        stored = []
        try? handle?.close()
        handle = nil
        try? FileManager.default.removeItem(at: fileURL)
        openHandle()
        lock.unlock()
        DispatchQueue.main.async { self.lines = [] }
    }
}

/// Central app state shared by all screens.
public final class AppState: ObservableObject {
    @Published public var settings: NovaForgeSettings {
        didSet { saveSettings() }
    }
    /// Masked Apple ID email for display only. The password is NEVER stored.
    @Published public var appleEmailMasked: String = ""
    @Published public var pairedDeviceName: String = ""
    @Published public var selectedIPA: IPAInfo?
    @Published public var statusMessage: String = "Ready"

    // MARK: Apple ID session (Phase 1: GrandSlam login + developer portal)

    /// The signed-in account (tokens only, never the password), loaded
    /// from account.plist at launch when a previous sign-in saved one.
    @Published public var account: Account?
    @Published public var teams: [Team] = []
    @Published public var selectedTeamID: String = ""
    @Published public var appIDs: [PortalAppID] = []
    @Published public var isBusy: Bool = false
    @Published public var busyMessage: String = ""
    /// Set while Apple is waiting for a second-factor code; the account
    /// screen presents it and answers through `answerCode`.
    @Published public var codePrompt: CodePrompt?

    // MARK: Pairing / device / signing (Phase 2)

    @Published public var pairingRecord: PairingRecord?
    @Published public var pairingStatus: String = ""
    @Published public var pairingCode: String = ""
    @Published public var isPairing: Bool = false
    @Published public var deviceConnected: Bool = false
    @Published public var deviceStatus: String = "Not connected"
    @Published public var installedApps: [InstalledAppInfo] = []
    @Published public var signedIPAURL: URL?
    @Published public var certSummaries: [CertSummary] = []

    // MARK: Pair & tunnel status (v5.4)

    /// Loopback tunnel (WireGuard app or the other VPN app for this
    /// job) currently up, per TunnelStatus detection. Refreshed by
    /// the Pair & Tunnel section on appear / timer / foreground.
    @Published public var tunnelConnected: Bool = false
    @Published public var tunnelDetail: String = ""
    /// Picture in Picture window live over Settings while pairing.
    @Published public var pipActive: Bool = false
    @Published public var pipError: String = ""
    /// True when the user has denied notification permission, so
    /// the Pair screen can warn that the code backup is off.
    @Published public var notificationsDenied: Bool = false

    /// PiP keep-alive + code display used while pairing. Its host
    /// view is embedded in the Pair screen.
    public let pairingPiP = PairingPictureInPicture()

    public func refreshTunnelStatus() {
        let result: TunnelStatus.Result = TunnelStatus.check()
        if tunnelConnected != result.connected
            || tunnelDetail != result.detail {
            tunnelConnected = result.connected
            tunnelDetail = result.detail
            logs.log("tunnel: \(result.connected ? "connected" : "not connected") (\(result.detail))")
        }
    }

    public var pairingRunner: PairingRunner?
    public var deviceSession: DeviceSession?

    private var grandSlam: GrandSlam?
    private var codeContinuation: CheckedContinuation<String?, Never>?

    public var isSignedIn: Bool { account != nil }
    public var selectedTeam: Team? {
        teams.first(where: { $0.id == selectedTeamID })
    }

    public let logs = LogStore()
    public let wgLoop = WGLoop()
    private var cancellables: Set<AnyCancellable> = []

    public init() {
        settings = Self.loadSettings()
        // Forward nested ObservableObject changes so views observing only
        // AppState still refresh when logs / wgLoop change.
        logs.objectWillChange
            .sink { [weak self] _ in self?.objectWillChange.send() }
            .store(in: &cancellables)
        wgLoop.objectWillChange
            .sink { [weak self] _ in self?.objectWillChange.send() }
            .store(in: &cancellables)
        wgLoop.onLog = { [weak self] message in self?.logs.log(message) }
        pairingPiP.onStateChange = { [weak self] active, error in
            DispatchQueue.main.async {
                self?.pipActive = active
                self?.pipError = error
            }
        }
        refreshTunnelStatus()
        let logStore = logs
        NovaLog.handler = { message in logStore.log(message) }
        pairingRecord = PairingRecord.load()
        if let record = pairingRecord {
            pairedDeviceName = record.peer.name.isEmpty
                ? "Paired device" : record.peer.name
        }
        account = Account.load()
        if let account = account {
            appleEmailMasked = Masking.maskEmail(account.email)
        }
        logs.log("NovaForge started")
    }

    private static func loadSettings() -> NovaForgeSettings {
        let url = NovaForgePaths.file("settings.json")
        guard let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(NovaForgeSettings.self, from: data)
        else { return NovaForgeSettings() }
        return decoded
    }

    private func saveSettings() {
        guard let data = try? JSONEncoder().encode(settings) else { return }
        try? NovaForgePaths.writePrivate(data, to: NovaForgePaths.file("settings.json"))
    }

    // MARK: - Sign-in flow

    /// Called by the login flow when Apple wants a second-factor code.
    /// Suspends until the UI answers with `answerCode`.
    public func requestCode(_ prompt: CodePrompt) async -> String? {
        await withCheckedContinuation { continuation in
            DispatchQueue.main.async {
                self.codeContinuation = continuation
                self.codePrompt = prompt
            }
        }
    }

    /// UI answer to a code prompt: a 6-digit code, an option answer
    /// ("text:<id>", "call:<id>", "devices", "again"), or nil to cancel.
    public func answerCode(_ answer: String?) {
        let continuation = codeContinuation
        codeContinuation = nil
        codePrompt = nil
        continuation?.resume(returning: answer)
    }

    public func signIn(email: String, password: String) async throws {
        await MainActor.run {
            isBusy = true
            busyMessage = "Signing in to Apple"
        }
        do {
            let ask: CodeAsk = { [weak self] prompt in
                guard let self = self else { return nil }
                return await self.requestCode(prompt)
            }
            let status: (String) -> Void = { [weak self] message in
                DispatchQueue.main.async {
                    self?.busyMessage = message
                    self?.statusMessage = message
                }
            }
            let (gs, signedIn) = try await GrandSlamLogin.login(
                email: email, password: password, settings: settings,
                ask: ask, status: status)
            do {
                try signedIn.save()
            } catch {
                logs.log("Could not save the session: \(error)")
            }
            await MainActor.run {
                grandSlam = gs
                account = signedIn
                appleEmailMasked = Masking.maskEmail(signedIn.email)
                teams = []
                appIDs = []
                selectedTeamID = ""
                isBusy = false
                busyMessage = ""
            }
            logs.log("Signed in as \(Masking.maskEmail(signedIn.email))")
            do {
                try await loadTeams()
            } catch {
                logs.log("Could not load teams: \(error)")
            }
        } catch {
            await MainActor.run {
                isBusy = false
                busyMessage = ""
                codePrompt = nil
            }
            throw error
        }
    }

    public func signOut() {
        answerCode(nil)
        try? FileManager.default.removeItem(
            at: NovaForgePaths.file("account.plist"))
        grandSlam = nil
        account = nil
        teams = []
        appIDs = []
        selectedTeamID = ""
        appleEmailMasked = ""
        logs.log("Signed out")
    }

    /// A portal client on a live session, resuming the saved one
    /// (refreshing the Xcode token) when this launch has not yet.
    public func ensurePortal() async throws -> PortalClient {
        // Only reuse the cached session while its Xcode token is still
        // fresh; an expired one falls through to resume(), which
        // refreshes the token instead of failing every portal call.
        if let gs = grandSlam, let account = account, account.tokenFresh {
            return PortalClient(gs: gs, account: account)
        }
        guard account != nil else {
            throw LoginError.other(
                "Not signed in. Sign in with your Apple ID first.")
        }
        let (gs, resumed) = try await GrandSlamLogin.resume(settings: settings)
        await MainActor.run {
            grandSlam = gs
            account = resumed
            appleEmailMasked = Masking.maskEmail(resumed.email)
        }
        return PortalClient(gs: gs, account: resumed)
    }

    public func refreshSession() async throws {
        await MainActor.run { grandSlam = nil }
        _ = try await ensurePortal()
        try await loadTeams()
    }

    public func loadTeams() async throws {
        let portal = try await ensurePortal()
        let list = try await portal.teams()
        await MainActor.run {
            teams = list
            if !list.contains(where: { $0.id == selectedTeamID }) {
                selectedTeamID = list.first?.id ?? ""
            }
        }
        logs.log("Loaded \(list.count) team(s)")
    }

    public func loadAppIDs() async throws {
        if teams.isEmpty {
            try await loadTeams()
        }
        guard !selectedTeamID.isEmpty else {
            throw PortalError("No developer team on this account.",
                              code: 0)
        }
        let portal = try await ensurePortal()
        let list = try await portal.appIDs(teamID: selectedTeamID)
        let sorted = list.sorted(by: { $0.identifier < $1.identifier })
        await MainActor.run { appIDs = sorted }
        logs.log("Loaded \(sorted.count) App ID(s)")
    }

    public func createAppID(identifier: String, name: String) async throws {
        guard !selectedTeamID.isEmpty else {
            throw PortalError("No developer team selected.", code: 0)
        }
        let portal = try await ensurePortal()
        let created = try await portal.addAppID(
            teamID: selectedTeamID, identifier: identifier, name: name)
        logs.log("Created App ID \(created.identifier)")
        try await loadAppIDs()
    }

    public func deleteAppID(_ app: PortalAppID) async throws {
        guard !selectedTeamID.isEmpty else {
            throw PortalError("No developer team selected.", code: 0)
        }
        let portal = try await ensurePortal()
        try await portal.deleteAppID(teamID: selectedTeamID, app: app)
        logs.log("Deleted App ID \(app.identifier)")
        try await loadAppIDs()
    }
}
