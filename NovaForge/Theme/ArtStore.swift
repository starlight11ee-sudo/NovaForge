import UIKit

/// Backgrounds are embedded in the source so they show up however the project was built.
enum ArtStore {
    private static var cache: [String: UIImage] = [:]
    private static let table: [String: String] = [
        "bloom": Art_bloom.jpeg,
        "glacier": Art_glacier.jpeg,
        "horizon": Art_horizon.jpeg,
        "monolith": Art_monolith.jpeg,
        "nebula": Art_nebula.jpeg,
        "portal": Art_portal.jpeg,
        "saturn": Art_saturn.jpeg,
        "storm": Art_storm.jpeg,
        "twinmoons": Art_twinmoons.jpeg,
        "verdant": Art_verdant.jpeg
    ]
    static func background(_ id: String) -> UIImage? {
        if let c = cache[id] { return c }
        if let named = UIImage(named: "bg_\(id)") { cache[id] = named; return named }
        guard let b64 = table[id], let d = Data(base64Encoded: b64), let img = UIImage(data: d) else { return nil }
        cache[id] = img
        return img
    }
}
