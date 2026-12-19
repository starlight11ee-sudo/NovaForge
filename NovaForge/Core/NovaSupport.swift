import Foundation

/// Support types ported from NovaForge v6.6 (NovaLog + Plist from
/// HTTPClient.swift, NovaForgePaths from AppState.swift) for the
/// ported Device/ and Sign/ code.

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
