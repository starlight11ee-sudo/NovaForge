import Foundation

/// More RAM (Increased Memory Limit): Auto turns it on only when
/// the app itself asks for it, On always, Off never.
enum RamMode: String, CaseIterable, Identifiable {
    case auto, on, off
    var id: String { rawValue }
    var label: String {
        switch self {
        case .auto: return "Auto"
        case .on: return "On"
        case .off: return "Off"
        }
    }
}

/// Sign-tab options, same as the Python UI: More RAM
/// (Auto/On/Off), Extensions (Remove, or Keep and register their
/// App IDs) and Reuse an App ID. The signed IPA is always deleted
/// after installing.
struct SignOptions {
    var ramMode: RamMode = .auto
    var removeExtensions = true
    /// Bundle ID of an existing App ID the main app takes over.
    /// nil = normal behaviour (use or create the app's own App ID).
    var reuseAppID: String? = nil
    var keep = false
}

struct InstalledApp: Identifiable, Hashable {
    var id: String { ident }
    let name: String
    let ident: String
    let daysLeft: Int?
    /// Icon PNG from the IPA this app was signed from, when known.
    var iconData: Data? = nil
}

struct AppIDInfo: Identifiable, Hashable {
    var id: String { bundleID }
    let name: String
    let bundleID: String
    let daysLeft: Int
    /// Icon PNG from the IPA this App ID was signed from.
    var iconData: Data? = nil
}

typealias Progress = (_ fraction: Double, _ message: String) -> Void
typealias LogSink = (_ level: LogLevel, _ text: String) -> Void

enum EngineError: LocalizedError {
    case message(String)
    var errorDescription: String? {
        switch self {
        case .message(let text):
            return text
        }
    }
}

/// Human-readable error text. Several ported error types are only
/// CustomStringConvertible, so localizedDescription would hide the
/// real message behind a generic "operation couldn't be completed".
func errorText(_ error: Error) -> String {
    if let localized = error as? LocalizedError,
       let text = localized.errorDescription, !text.isEmpty {
        return text
    }
    return String(describing: error)
}
