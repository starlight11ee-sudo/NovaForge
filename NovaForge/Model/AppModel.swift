import SwiftUI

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
    @Published var tunnelConnected = false
    @Published var deviceConnected = false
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
        Task {
            do { try await work(); status = .done; message = "Done"; progress = 1 }
            catch { status = .failed; message = error.localizedDescription; append(.bad, "Error: \(error.localizedDescription)") }
            refreshTunnelStatus()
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
    }

    func connectPhone() {
        run("Connecting to the phone") { [self] in
            let session = try await engine.connect(record: pairing.record)
            append(.ok, "Connected to \(session.deviceName.isEmpty ? "this iPhone" : session.deviceName) (\(session.serviceNames.count) services)")
        }
    }

    func scanApps() {
        run("Scanning") { [self] in
            apps = try await engine.scanApps(record: pairing.record, log: sink)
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
                return AppIDInfo(name: a.name, bundleID: a.identifier, daysLeft: days)
            }
            append(.ok, "\(ids.count) App ID(s)" + (team.free ? " of \(Portal.freeAppIDs) allowed" : ""))
        }
    }

    func prepareCertificate() {
        run("Checking certificate") { [self] in
            let portal = try await apple.portal()
            let team = try await apple.team(portal)
            do {
                let cert = try await portal.certificate(team: team.id)
                let info = try? DER.certInfo(cert.der)
                let exp = info.map { Date(timeIntervalSince1970: TimeInterval($0.notAfter)).formatted(date: .abbreviated, time: .omitted) } ?? "?"
                append(.ok, "Development certificate ready: serial \(cert.serial.prefix(12)), expires \(exp)")
            } catch let e as PortalError where e.code == Portal.certsFull {
                throw PortalError(message: "This team already has the most development certificates Apple allows (code 7460). They belong to other tools, so NovaForge does not revoke them by itself.", code: e.code)
            }
        }
    }

    func sign(_ ipa: URL, _ o: SignOptions) {
        run("Signing") { [self] in
            try await engine.signAndInstall(
                ipa: ipa, options: o, apple: apple,
                record: pairing.record, log: sink, progress: prog)
        }
    }

    func refresh(_ a: InstalledApp, renew: Bool) {
        run("Refreshing") { [self] in
            try await engine.refresh(
                ident: a.ident, renew: renew, apple: apple,
                record: pairing.record, log: sink, progress: prog)
            apps = try await engine.scanApps(record: pairing.record, log: sink)
        }
    }

    func refreshAll() {
        run("Refreshing profiles") { [self] in
            let summary = try await engine.refreshAll(
                apple: apple, record: pairing.record,
                log: sink, progress: prog)
            append(.ok, summary)
            apps = try await engine.scanApps(record: pairing.record, log: sink)
        }
    }

    func jit(_ a: InstalledApp) {
        run("Enabling JIT") { [self] in try engine.enableJIT(ident: a.ident) }
    }

    func clearLog() { log.removeAll() }
}
