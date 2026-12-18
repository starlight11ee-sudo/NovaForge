import Foundation

/// Peek inside an IPA: bundle id, name, version and icon names from
/// Payload/<App>.app/Info.plist. This only displays information;
/// it does not sign or install (not ported yet, see PORTING.md).
public struct IPAInfo: Identifiable {
    public var id: String { bundleID ?? appFolderName }
    public let fileName: String
    public let fileSize: Int
    public let appFolderName: String
    public let bundleID: String?
    public let displayName: String?
    public let version: String?
    public let build: String?
    public let minimumOSVersion: String?
    public let iconFileNames: [String]
    public let entryCount: Int
    public let extensionNames: [String]
    public let hasEmbeddedProvisioningProfile: Bool
}

public enum IPAInspector {
    public enum IPAError: Error, CustomStringConvertible {
        case noAppBundle
        case badInfoPlist
        public var description: String {
            switch self {
            case .noAppBundle: return "no Payload/*.app found in this IPA"
            case .badInfoPlist: return "could not parse Info.plist"
            }
        }
    }

    public static func inspect(url: URL) throws -> IPAInfo {
        let data = try Data(contentsOf: url)
        return try inspect(data: data, fileName: url.lastPathComponent)
    }

    public static func inspect(data: Data, fileName: String) throws -> IPAInfo {
        let zip = try ZipReader(data: data)

        // Payload/<App>.app/Info.plist
        let infoEntry = zip.entries.first { entry in
            let parts = entry.name.split(separator: "/")
            return parts.count == 3 && parts[0] == "Payload"
                && parts[1].hasSuffix(".app") && parts[2] == "Info.plist"
        }
        guard let infoEntry else { throw IPAError.noAppBundle }
        let appFolder = String(infoEntry.name.split(separator: "/")[1])

        let plistData = try zip.data(for: infoEntry)
        guard let plist = try? PropertyListSerialization.propertyList(
            from: plistData, options: [], format: nil) as? [String: Any] else {
            throw IPAError.badInfoPlist
        }

        var iconNames: [String] = []
        if let icons = plist["CFBundleIcons"] as? [String: Any],
           let primary = icons["CFBundlePrimaryIcon"] as? [String: Any],
           let files = primary["CFBundleIconFiles"] as? [String] {
            iconNames.append(contentsOf: files)
        }
        if let legacy = plist["CFBundleIconFiles"] as? [String] {
            iconNames.append(contentsOf: legacy)
        }
        if let single = plist["CFBundleIconFile"] as? String {
            iconNames.append(single)
        }

        let prefix = "Payload/\(appFolder)/"
        var extensions = Set<String>()
        for entry in zip.entries where entry.name.hasPrefix(prefix + "PlugIns/") {
            let rest = entry.name.dropFirst((prefix + "PlugIns/").count)
            if let first = rest.split(separator: "/").first,
               first.hasSuffix(".appex") {
                extensions.insert(String(first))
            }
        }

        return IPAInfo(
            fileName: fileName,
            fileSize: data.count,
            appFolderName: appFolder,
            bundleID: plist["CFBundleIdentifier"] as? String,
            displayName: (plist["CFBundleDisplayName"] as? String)
                ?? (plist["CFBundleName"] as? String),
            version: plist["CFBundleShortVersionString"] as? String,
            build: plist["CFBundleVersion"] as? String,
            minimumOSVersion: plist["MinimumOSVersion"] as? String,
            iconFileNames: iconNames,
            entryCount: zip.entries.count,
            extensionNames: extensions.sorted(),
            hasEmbeddedProvisioningProfile:
                zip.entry(named: prefix + "embedded.mobileprovision") != nil)
    }
}
