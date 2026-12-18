import Foundation

/// App-wide log hook. The app sets `handler` (e.g. to feed its log store);
/// every line is also printed. Never log passwords or tokens through here.
public enum NovaLog {
    public static var handler: ((String) -> Void)?

    public static func log(_ s: String) {
        print(s)
        handler?(s)
    }
}

public struct HTTPResult {
    public let status: Int
    public let data: Data

    public init(status: Int, data: Data) {
        self.status = status
        self.data = data
    }

    public var ok: Bool { status >= 200 && status < 300 }
}

public struct HTTPClientError: Error, CustomStringConvertible {
    public let message: String

    public init(_ message: String) {
        self.message = message
    }

    public var description: String { message }
}

/// Minimal HTTP client over an ephemeral URLSession (no cache, no cookies
/// kept). HTTP error statuses are returned, not thrown, so callers can
/// inspect them; only transport errors and bad URLs throw.
///
/// With `fresh: true` every request gets a throwaway session, so no
/// connection is ever reused and no cookies are stored or resent. GrandSlam
/// needs this: gsa.apple.com has answered reused connections with 5xx, and
/// the original Python client deliberately used a fresh connection per
/// request for exactly that reason.
public final class HTTPClient {
    private let session: URLSession?
    public let timeout: TimeInterval
    public let fresh: Bool

    public init(timeout: TimeInterval = 60, fresh: Bool = false) {
        self.timeout = timeout
        self.fresh = fresh
        session = fresh ? nil : Self.makeSession(timeout: timeout, fresh: false)
    }

    private static func makeSession(timeout: TimeInterval,
                                    fresh: Bool) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.urlCache = nil
        if fresh {
            config.httpShouldSetCookies = false
            config.httpCookieStorage = nil
        }
        return URLSession(configuration: config)
    }

    public func request(method: String, url: String,
                        headers: [String: String], body: Data?) async throws -> HTTPResult {
        guard let target = URL(string: url) else {
            throw HTTPClientError("bad URL: \(url)")
        }
        var request = URLRequest(url: target)
        request.httpMethod = method
        request.timeoutInterval = timeout
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        for (name, value) in headers {
            request.setValue(value, forHTTPHeaderField: name)
        }
        request.httpBody = body
        let active = session ?? Self.makeSession(timeout: timeout, fresh: true)
        defer {
            if fresh {
                active.finishTasksAndInvalidate()
            }
        }
        do {
            let (data, response) = try await active.data(for: request)
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            return HTTPResult(status: status, data: data)
        } catch let error as HTTPClientError {
            throw error
        } catch {
            throw HTTPClientError(error.localizedDescription)
        }
    }

    public func get(url: String, headers: [String: String] = [:]) async throws -> HTTPResult {
        try await request(method: "GET", url: url, headers: headers, body: nil)
    }

    public func post(url: String, headers: [String: String] = [:],
                     body: Data) async throws -> HTTPResult {
        try await request(method: "POST", url: url, headers: headers, body: body)
    }

    public func postJSON(url: String, headers: [String: String] = [:],
                         json: [String: Any]) async throws -> HTTPResult {
        try await request(method: "POST", url: url,
                          headers: Self.jsonHeaders(headers),
                          body: Self.jsonData(json))
    }

    public func putJSON(url: String, headers: [String: String] = [:],
                        json: [String: Any]) async throws -> HTTPResult {
        try await request(method: "PUT", url: url,
                          headers: Self.jsonHeaders(headers),
                          body: Self.jsonData(json))
    }

    public func patch(url: String, headers: [String: String],
                      body: Data) async throws -> HTTPResult {
        try await request(method: "PATCH", url: url, headers: headers, body: body)
    }

    public func getJSON(url: String,
                        headers: [String: String] = [:]) async throws -> (status: Int, json: [String: Any]) {
        let result = try await get(url: url, headers: headers)
        if result.data.isEmpty {
            return (status: result.status, json: [:])
        }
        guard let object = try? JSONSerialization.jsonObject(with: result.data),
              let dict = Plist.asDict(object) else {
            throw HTTPClientError("HTTP \(result.status): answer is not a JSON object")
        }
        return (status: result.status, json: dict)
    }

    private static func jsonHeaders(_ headers: [String: String]) -> [String: String] {
        var out = headers
        let hasContentType = out.keys.contains { $0.lowercased() == "content-type" }
        if !hasContentType {
            out["Content-Type"] = "application/json"
        }
        return out
    }

    private static func jsonData(_ json: [String: Any]) -> Data {
        (try? JSONSerialization.data(withJSONObject: json)) ?? Data("{}".utf8)
    }
}

/// Plist parsing/serializing plus tolerant accessors for the untyped
/// dictionaries Apple answers with (also handy for JSON dictionaries, whose
/// values bridge the same way: NSString/NSNumber/NSArray/NSDictionary).
public enum Plist {
    /// A plist dictionary, also when the answer is a bare `<dict>` without
    /// the `<plist>` root.
    public static func parse(_ data: Data) -> [String: Any]? {
        var bytes = data
        if let text = String(data: data, encoding: .utf8) {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("<dict") {
                bytes = Data("<plist version=\"1.0\">\(trimmed)</plist>".utf8)
            }
        }
        guard let object = try? PropertyListSerialization.propertyList(
            from: bytes, options: [], format: nil) else {
            return nil
        }
        return asDict(object)
    }

    /// XML plist data. Values must be plist types (String, Data, Bool,
    /// numbers, arrays, dictionaries, Date); anything else yields empty data.
    public static func serialize(_ dict: [String: Any]) -> Data {
        (try? PropertyListSerialization.data(
            fromPropertyList: dict, format: .xml, options: 0)) ?? Data()
    }

    public static func parseJSON(_ data: Data) -> [String: Any] {
        JSONDict.parseJSON(data)
    }

    // MARK: - Accessors (missing/wrong-typed values give the empty default)

    public static func string(_ d: [String: Any], _ k: String) -> String {
        optString(d, k) ?? ""
    }

    public static func optString(_ d: [String: Any], _ k: String) -> String? {
        if let value = d[k] as? String { return value }
        if let value = d[k] as? NSString { return value as String }
        return nil
    }

    public static func int(_ d: [String: Any], _ k: String) -> Int? {
        guard let value = d[k], !isBoolValue(value) else { return nil }
        if let number = value as? NSNumber { return number.intValue }
        if let int = value as? Int { return int }
        return nil
    }

    public static func data(_ d: [String: Any], _ k: String) -> Data? {
        if let value = d[k] as? Data { return value }
        if let value = d[k] as? NSData { return value as Data }
        return nil
    }

    public static func dict(_ d: [String: Any], _ k: String) -> [String: Any]? {
        guard let value = d[k] else { return nil }
        return asDict(value)
    }

    /// The dictionary entries of an array value (non-dictionaries dropped).
    public static func array(_ d: [String: Any], _ k: String) -> [[String: Any]] {
        guard let value = d[k] else { return [] }
        if let list = value as? [Any] {
            return list.compactMap { asDict($0) }
        }
        if let list = value as? NSArray {
            return list.compactMap { asDict($0) }
        }
        return []
    }

    /// True only for an actual boolean (a plist/JSON `true`), not for 1.
    public static func bool(_ d: [String: Any], _ k: String) -> Bool {
        guard let value = d[k], isBoolValue(value) else { return false }
        if let number = value as? NSNumber { return number.boolValue }
        if let flag = value as? Bool { return flag }
        return false
    }

    // MARK: - Bridging helpers

    /// `[String: Any]` view of a dictionary from plist/JSON parsing.
    public static func asDict(_ value: Any) -> [String: Any]? {
        if let dict = value as? [String: Any] { return dict }
        guard let dict = value as? NSDictionary else { return nil }
        var out: [String: Any] = [:]
        for key in dict.allKeys {
            if let name = key as? String, let entry = dict.object(forKey: key) {
                out[name] = entry
            }
        }
        return out
    }

    /// Whether the value is a boolean rather than a number. Plist/JSON
    /// booleans arrive as a boolean NSNumber subclass; a plain NSNumber(1)
    /// must not count (and must still read as the integer 1).
    static func isBoolValue(_ value: Any) -> Bool {
        let kind = String(describing: type(of: value))
        return kind == "Bool" || kind.contains("Boolean")
    }
}

/// JSON object parsing with the same tolerant shape as `Plist`.
public enum JSONDict {
    /// The JSON object in `data`, or an empty dictionary when there is none.
    public static func parseJSON(_ data: Data) -> [String: Any] {
        guard !data.isEmpty,
              let object = try? JSONSerialization.jsonObject(with: data),
              let dict = Plist.asDict(object) else {
            return [:]
        }
        return dict
    }
}
