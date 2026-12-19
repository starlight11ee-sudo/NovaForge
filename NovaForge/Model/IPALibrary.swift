import Foundation

/// One IPA saved in the Sign tab library.
struct SavedIPA: Identifiable, Codable, Equatable {
    let id: UUID
    /// File inside the library folder.
    let fileName: String
    var displayName: String
    var size: Int64
    var dateAdded: Date
    /// Icon PNG file inside the library folder, when extracted.
    var iconFileName: String?
}

/// Loaded IPAs stay saved in the app sandbox so they survive
/// relaunch: files under Application Support/NovaForge/
/// ipa-library, index as JSON beside them. Swipe-to-delete in
/// the Sign tab removes both the entry and its files.
@MainActor
final class IPALibrary: ObservableObject {
    @Published private(set) var items: [SavedIPA] = []

    private var folder: URL {
        let dir = NovaForgePaths.home
            .appendingPathComponent("ipa-library", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        return dir
    }

    private var indexFile: URL {
        NovaForgePaths.home.appendingPathComponent("ipa-library.json")
    }

    init() { load() }

    func url(for item: SavedIPA) -> URL {
        folder.appendingPathComponent(item.fileName)
    }

    func iconData(for item: SavedIPA) -> Data? {
        guard let iconFileName = item.iconFileName else { return nil }
        return try? Data(contentsOf:
            folder.appendingPathComponent(iconFileName))
    }

    /// Copies a picked IPA into the library (replacing a saved
    /// copy with the same file name) and returns its entry.
    /// File copy + icon extraction run off the main thread.
    func add(from source: URL) async -> SavedIPA? {
        let folder = self.folder
        let copied: (fileName: String, size: Int64,
                     name: String?, icon: Data?)? =
            await Task.detached(priority: .utility) {
                () -> (fileName: String, size: Int64,
                       name: String?, icon: Data?)? in
                let fileName = source.lastPathComponent
                let dest = folder.appendingPathComponent(fileName)
                try? FileManager.default.removeItem(at: dest)
                do {
                    try FileManager.default.copyItem(
                        at: source, to: dest)
                } catch {
                    return nil
                }
                let size = (try? FileManager.default
                    .attributesOfItem(atPath: dest.path)[.size]
                    as? NSNumber)?.int64Value ?? 0
                let info = try? IPAInspector.inspect(url: dest)
                let icon = IPAInspector.iconData(url: dest)
                return (fileName, size, info?.displayName, icon)
            }.value
        guard let copied else { return nil }

        var iconFileName: String? = nil
        if let icon = copied.icon {
            iconFileName = copied.fileName + ".icon.png"
            try? icon.write(to: folder
                .appendingPathComponent(iconFileName!),
                options: [.atomic])
        }
        let entry = SavedIPA(
            id: UUID(),
            fileName: copied.fileName,
            displayName: copied.name ?? copied.fileName,
            size: copied.size,
            dateAdded: Date(),
            iconFileName: iconFileName)
        items.removeAll { $0.fileName == entry.fileName }
        items.insert(entry, at: 0)
        save()
        Diagnostics.logDevice(
            "library: saved \(entry.fileName) "
            + "(\(entry.size) bytes)")
        return entry
    }

    func delete(_ item: SavedIPA) {
        try? FileManager.default.removeItem(at: url(for: item))
        if let iconFileName = item.iconFileName {
            try? FileManager.default.removeItem(at: folder
                .appendingPathComponent(iconFileName))
        }
        items.removeAll { $0.id == item.id }
        save()
        Diagnostics.logDevice("library: deleted \(item.fileName)")
    }

    private func load() {
        guard let data = try? Data(contentsOf: indexFile),
              let decoded = try? JSONDecoder()
                .decode([SavedIPA].self, from: data)
        else { return }
        // Drop entries whose file vanished (e.g. manual cleanup).
        items = decoded.filter {
            FileManager.default.fileExists(atPath: url(for: $0).path)
        }
    }

    private func save() {
        guard let data = try? JSONEncoder().encode(items) else {
            return
        }
        try? data.write(to: indexFile, options: [.atomic])
    }
}
