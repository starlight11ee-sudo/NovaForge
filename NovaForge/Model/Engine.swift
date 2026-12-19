import Foundation

/// Sign-tab options. `ram` = Increased Memory Limit, `removeExtensions`
/// = sign without app extensions (saves App ID slots), `keep` = keep
/// the signed IPA file after installing.
struct SignOptions {
    var ram = false
    var removeExtensions = false
    var keep = false
}

struct InstalledApp: Identifiable, Hashable {
    var id: String { ident }
    let name: String
    let ident: String
    let daysLeft: Int?
}

struct AppIDInfo: Identifiable, Hashable {
    var id: String { bundleID }
    let name: String
    let bundleID: String
    let daysLeft: Int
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
