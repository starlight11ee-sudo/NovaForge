import SwiftUI

@MainActor
final class PairingService: ObservableObject {
    enum Phase: Equatable {
        case idle, waiting, connected
        case code(String, attempt: Int)
        case paired(String)
        case failed(String)
    }
    static let displayName = "NovaForge"
    static let maxTries = 3
    static let localNetworkHelp = "This app may not use the local network: turn it on for NovaForge in Settings › Privacy & Security › Local Network."

    @Published var phase: Phase = .idle { didSet { updatePiP() } }
    @Published var wrongLeft: Int?
    @Published var logLines: [String] = []
    @Published var record: PairingRecord?

    private var announcer: Announcer?
    private var watchdog: Task<Void, Never>?
    private var wrong = 0

    init() {
        Self.importBundledPairingIfNeeded()
        if let d = try? Data(contentsOf: PairingRecord.fileURL), let r = PairingRecord.load(d) {
            record = r; phase = .paired(r.peer.name.isEmpty ? "your iPhone" : r.peer.name)
        }
    }

    /// Pairing auto-import: when NovaForge was signed by the Python
    /// app, the signer embeds its pairing record as `pairing.plist`
    /// in the .app root, so this install needs no re-pairing. A
    /// valid bundled record that differs from the stored one
    /// replaces it; an invalid bundled file changes nothing and
    /// the existing record is kept.
    private static func importBundledPairingIfNeeded() {
        let candidates = [
            Bundle.main.bundleURL.appendingPathComponent("pairing.plist"),
            Bundle.main.url(forResource: "pairing",
                            withExtension: "plist"),
        ].compactMap { $0 }
        guard let bundled = candidates.first(where: {
            FileManager.default.fileExists(atPath: $0.path)
        }), let data = try? Data(contentsOf: bundled) else { return }
        guard let record = PairingRecord.load(data),
              !record.host.identifier.isEmpty,
              !record.peer.identifier.isEmpty
                || !record.peer.publicKey.isEmpty else {
            Diagnostics.logDevice(
                "pairing: bundled pairing.plist is not a valid "
                + "pairing record; keeping the stored record")
            return
        }
        let stored = try? Data(contentsOf: PairingRecord.fileURL)
        if stored == data { return }
        do {
            try data.write(to: PairingRecord.fileURL, options: [.atomic])
            Diagnostics.logDevice(
                "pairing: imported bundled pairing file")
        } catch {
            Diagnostics.logDevice(
                "pairing: bundled pairing import failed: "
                + error.localizedDescription)
        }
    }

    var isRunning: Bool { switch phase { case .waiting, .connected, .code: return true; default: return false } }
    var pairingFile: URL? { FileManager.default.fileExists(atPath: PairingRecord.fileURL.path) ? PairingRecord.fileURL : nil }

    private func log(_ s: String) { logLines.append(s); if logLines.count > 200 { logLines.removeFirst(50) } }

    func start() {
        guard !isRunning else { return }
        wrong = 0; wrongLeft = nil; logLines = []
        Diagnostics.resetPairingLog(); Diagnostics.markPairing(true)
        Diagnostics.logPairing("start; build problems: \(Diagnostics.buildProblems.count)")
        KeepAlive.shared.start()
        PiPController.shared.onLog = { Diagnostics.logPairing($0) }
        PiPController.shared.begin()
        let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let a = Announcer(displayName: Self.displayName, directory: dir,
                          onState: { [weak self] st in Task { @MainActor in self?.handle(st) } },
                          onLog: { [weak self] line in Diagnostics.logPairing(line); Task { @MainActor in self?.log(line) } })
        announcer = a
        phase = .waiting
        do { try a.start() } catch { fail(error.localizedDescription); return }

        let began = Date()
        watchdog = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard let self, let a = self.announcer, self.phase == .waiting else { continue }
                let waited = Date().timeIntervalSince(began)
                if waited > 20, !a.anySent {
                    self.log("nothing could be sent (\(a.sendErrors)): no Local Network access")
                    self.fail(Self.localNetworkHelp); return
                }
                if waited > 600 { self.fail("Settings did not connect within 10 minutes"); return }
            }
        }
    }

    func cancel() {
        announcer?.stop(); finish()
        phase = record.map { Phase.paired($0.peer.name.isEmpty ? "your iPhone" : $0.peer.name) } ?? Phase.idle
    }

    private func fail(_ message: String) {
        announcer?.stop(); finish(); phase = .failed(message)
    }

    private func updatePiP() {
        let pip = PiPController.shared
        switch phase {
        case .idle: break
        case .waiting:
            pip.show(big: "Pairing…", sub: "Settings › Privacy & Security › Developer Mode › Pair with NovaForge")
        case .connected: pip.show(big: "Connected", sub: "Wait for the code…")
        case .code(let c, let n):
            pip.show(big: String(c.prefix(3)) + " " + String(c.dropFirst(3)), sub: "Type this on the iPhone · try \(n) of \(Self.maxTries)")
        case .paired(let name): pip.show(big: "Paired ✓", sub: name)
        case .failed(let m): pip.show(big: "Failed", sub: String(m.prefix(70)))
        }
    }

    private func finish() {
        watchdog?.cancel(); watchdog = nil; announcer = nil
        Diagnostics.markPairing(false)
        PiPController.shared.end(after: 5)
        KeepAlive.shared.stop()
    }

    private func handle(_ st: Announcer.State) {
        guard announcer != nil else { return }
        switch st {
        case .announcing: phase = .waiting
        case .connected: phase = .connected
        case .code(let c, let n):
            phase = .code(c, attempt: n); KeepAlive.shared.notify(code: c)
        case .wrong:
            wrong += 1; wrongLeft = Self.maxTries - wrong
            if wrong >= Self.maxTries { fail("Pairing failed after three tries") } else { phase = .waiting }
        case .paired(let r):
            if let xml = try? r.xml() { try? xml.write(to: PairingRecord.fileURL, options: .atomic) }
            record = r; finish()
            phase = .paired(r.peer.name.isEmpty ? "your iPhone" : r.peer.name)
        case .failed(let m): fail(m)
        case .stopped: break
        }
    }
}
