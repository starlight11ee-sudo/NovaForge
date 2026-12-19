import UIKit
import Darwin

/// Crash and pairing logs that survive the process, so a crash in the background can be read next launch.
enum Diagnostics {
    private static let lock = NSLock()
    private static var crashFD: Int32 = -1

    static var docs: URL { FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0] }
    static var crashURL: URL { docs.appendingPathComponent("crash.log") }
    static var pairingLogURL: URL { docs.appendingPathComponent("pairing.log") }
    static var appleLogURL: URL { docs.appendingPathComponent("apple.log") }
    static var deviceLogURL: URL { docs.appendingPathComponent("device.log") }
    static var runningFlagURL: URL { docs.appendingPathComponent("pairing.running") }

    /// Call once at launch.
    static func install() {
        signal(SIGPIPE, SIG_IGN)   // a write to a dead socket must never kill the app

        // A pairing that was running when the process vanished: iOS killed or suspended-and-killed it.
        if FileManager.default.fileExists(atPath: runningFlagURL.path) {
            appendFile(crashURL, "[\(stamp())] App was gone while pairing was running (killed by iOS, probably in the background).\n")
            try? FileManager.default.removeItem(at: runningFlagURL)
        }
        crashFD = open(crashURL.path, O_WRONLY | O_CREAT | O_APPEND, 0o644)

        NSSetUncaughtExceptionHandler { ex in
            Diagnostics.writeCrash("[\(Diagnostics.stamp())] EXCEPTION \(ex.name.rawValue): \(ex.reason ?? "")\n\(ex.callStackSymbols.joined(separator: "\n"))\n")
        }
        for sig in [SIGSEGV, SIGABRT, SIGILL, SIGTRAP, SIGBUS, SIGFPE] {
            signal(sig) { s in
                Diagnostics.writeCrash("[\(Diagnostics.stamp())] CRASH signal \(s)\n\(Thread.callStackSymbols.joined(separator: "\n"))\n")
                signal(s, SIG_DFL); raise(s)
            }
        }
    }

    private static func writeCrash(_ text: String) {
        guard crashFD >= 0 else { return }
        _ = text.withCString { write(crashFD, $0, strlen($0)) }
    }

    static func stamp() -> String {
        let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd HH:mm:ss"; return f.string(from: Date())
    }

    private static func appendFile(_ url: URL, _ text: String) {
        lock.lock(); defer { lock.unlock() }
        if let h = try? FileHandle(forWritingTo: url) {
            h.seekToEndOfFile(); h.write(Data(text.utf8)); try? h.close()
        } else { try? Data(text.utf8).write(to: url) }
    }

    // MARK: pairing log (synchronous, so the last line before a crash is on disk)

    static func logApple(_ line: String) { appendFile(appleLogURL, "[\(stamp())] \(line)\n") }
    static func logDevice(_ line: String) { appendFile(deviceLogURL, "[\(stamp())] \(line)\n") }
    static func resetPairingLog() { try? Data().write(to: pairingLogURL) }
    static func logPairing(_ line: String) { appendFile(pairingLogURL, "[\(stamp())] \(line)\n") }
    static func markPairing(_ running: Bool) {
        if running { try? Data().write(to: runningFlagURL) } else { try? FileManager.default.removeItem(at: runningFlagURL) }
    }

    static func clear() {
        for u in [crashURL, pairingLogURL, appleLogURL, deviceLogURL] { try? FileManager.default.removeItem(at: u) }
        close(crashFD); crashFD = open(crashURL.path, O_WRONLY | O_CREAT | O_APPEND, 0o644)
    }

    // MARK: report

    static var buildProblems: [String] {
        var out: [String] = []
        let modes = Bundle.main.object(forInfoDictionaryKey: "UIBackgroundModes") as? [String] ?? []
        if !modes.contains("audio") {
            out.append("This build has no Background Audio mode, so iOS will stop NovaForge when you open Settings. Add Signing & Capabilities › Background Modes › Audio, or UIBackgroundModes = audio in Info.plist.")
        }
        if Bundle.main.object(forInfoDictionaryKey: "NSLocalNetworkUsageDescription") == nil {
            out.append("NSLocalNetworkUsageDescription is missing from Info.plist, so Local Network access may be refused.")
        }
        return out
    }

    static func report() -> String {
        func read(_ u: URL) -> String { (try? String(contentsOf: u, encoding: .utf8)) ?? "" }
        let crash = read(crashURL), log = read(pairingLogURL), apple = read(appleLogURL), device = read(deviceLogURL)
        let v = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        let b = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        return """
        NovaForge \(v) (\(b)) · iOS \(UIDevice.current.systemVersion) · \(UIDevice.current.model)
        Build problems: \(buildProblems.isEmpty ? "none" : "\n" + buildProblems.joined(separator: "\n"))

        --- crash.log ---
        \(crash.isEmpty ? "(empty)" : crash)
        --- pairing.log (last run) ---
        \(log.isEmpty ? "(empty)" : log)
        --- apple.log ---
        \(apple.isEmpty ? "(empty)" : String(apple.suffix(6000)))
        --- device.log ---
        \(device.isEmpty ? "(empty)" : String(device.suffix(8000)))
        """
    }
}
