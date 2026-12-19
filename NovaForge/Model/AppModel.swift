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
    @Published var tunnelConnected = false
    @Published var deviceConnected = false
    /// True after Apple refuses a new development certificate because
    /// the team already holds the maximum (code 7460): another
    /// tool's certificate is blocking NovaForge.
    @Published var certificatesFull = false
    /// Drives the automatic revoke prompt in RootView. It appears
    /// by itself on code 7460; there is no revoke button in the UI.
    @Published var showRevokePrompt = false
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
                certificatesFull = false
                showRevokePrompt = false
                append(.ok, "Development certificate ready: serial \(cert.serial.prefix(12)), expires \(exp)")
            } catch let e as PortalError where e.code == Portal.certsFull {
                certificatesFull = true
                showRevokePrompt = true
                throw PortalError(message: "This team already has the most development certificates Apple allows (code 7460).", code: e.code)
            }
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
