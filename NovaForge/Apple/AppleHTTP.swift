import Foundation
import Security

struct HTTPResponse {
    let status: Int
    let data: Data
    var ok: Bool { (200..<300).contains(status) }
    var json: [String: Any] { ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]) ?? [:] }
}

struct NetError: Error, LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// One URLSession per request: GrandSlam has answered reused connections with 5xx.
enum AppleHTTP {
    static func send(_ method: String, _ url: String, headers: [(String, String)] = [], body: Data? = nil,
                     timeout: TimeInterval = 60) async throws -> HTTPResponse {
        guard let u = URL(string: url) else { throw NetError(message: "bad URL \(url)") }
        var req = URLRequest(url: u, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        req.httpMethod = method
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        req.httpBody = body
        let cfg = URLSessionConfiguration.ephemeral
        cfg.httpShouldUsePipelining = false; cfg.urlCache = nil
        let session = URLSession(configuration: cfg)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (d, r) = try await session.data(for: req)
            return HTTPResponse(status: (r as? HTTPURLResponse)?.statusCode ?? 0, data: d)
        } catch { throw NetError(message: error.localizedDescription) }
    }

    static func jsonBody(_ obj: Any) -> Data { (try? JSONSerialization.data(withJSONObject: obj)) ?? Data() }
}

enum PL {
    /// A plist dictionary, also when Apple sends a bare <dict> without the <plist> root.
    static func parse(_ data: Data) -> [String: Any]? {
        var d = data
        if let t = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines), t.hasPrefix("<dict") {
            d = Data("<plist version=\"1.0\">\(t)</plist>".utf8)
        }
        return (try? PropertyListSerialization.propertyList(from: d, options: [], format: nil)) as? [String: Any]
    }
    static func xml(_ obj: Any) -> Data { (try? PropertyListSerialization.data(fromPropertyList: obj, format: .xml, options: 0)) ?? Data() }
}

enum AppState {
    static var dir: URL {
        let d = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("NovaForge")
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }
    static func write(_ name: String, _ data: Data) { try? data.write(to: dir.appendingPathComponent(name), options: [.atomic, .completeFileProtection]) }
    static func read(_ name: String) -> Data? { try? Data(contentsOf: dir.appendingPathComponent(name)) }
    static func remove(_ name: String) { try? FileManager.default.removeItem(at: dir.appendingPathComponent(name)) }
}

enum KeychainStore {
    private static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "novaforge", kSecAttrAccount as String: account]
    }
    static func save(_ data: Data, account: String) {
        SecItemDelete(query(account) as CFDictionary)
        var q = query(account)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(q as CFDictionary, nil)
    }
    static func load(account: String) -> Data? {
        var q = query(account); q[kSecReturnData as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }
    static func delete(account: String) { SecItemDelete(query(account) as CFDictionary) }
}
