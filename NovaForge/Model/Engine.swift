import Foundation

/// Sign-tab options. Boost RAM (Increased Memory Limit) is always
/// on and the signed IPA is always deleted after installing, so
/// neither is a user toggle; only `removeExtensions` (sign without
/// app extensions, saves App ID slots) is shown, default on.
struct SignOptions {
    var ram = true
    var removeExtensions = true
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
    case notPorted(String)
    case message(String)
    var errorDescription: String? {
        switch self {
        case .notPorted(let what):
            return "\(what) is not ported to Swift yet. "
                + "Nothing was changed on the phone."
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
