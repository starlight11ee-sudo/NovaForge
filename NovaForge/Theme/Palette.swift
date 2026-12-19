import SwiftUI
import UIKit

extension UIColor {
    convenience init(hex: String) {
        var s = hex.trimmingCharacters(in: CharacterSet(charactersIn: "#"))
        if s.count == 3 { s = s.map { "\($0)\($0)" }.joined() }
        var v: UInt64 = 0
        Scanner(string: s).scanHexInt64(&v)
        self.init(red: CGFloat((v >> 16) & 255) / 255,
                  green: CGFloat((v >> 8) & 255) / 255,
                  blue: CGFloat(v & 255) / 255, alpha: 1)
    }
    func mixed(with other: UIColor, _ t: CGFloat) -> UIColor {
        var a: (CGFloat, CGFloat, CGFloat, CGFloat) = (0, 0, 0, 0)
        var b: (CGFloat, CGFloat, CGFloat, CGFloat) = (0, 0, 0, 0)
        getRed(&a.0, green: &a.1, blue: &a.2, alpha: &a.3)
        other.getRed(&b.0, green: &b.1, blue: &b.2, alpha: &b.3)
        return UIColor(red: a.0 + (b.0 - a.0) * t, green: a.1 + (b.1 - a.1) * t,
                       blue: a.2 + (b.2 - a.2) * t, alpha: 1)
    }
}

/// One of the 10 NovaForge looks (same ids/colors as the original web UI).
struct Palette: Identifiable, Equatable {
    let id: String
    let name: String
    let subtitle: String
    let a1: String      // main light tone
    let a2: String      // secondary tone
    let act: String     // accent
    let ink: String     // text on accent / deep tone

    var bgImage: UIImage? { ArtStore.background(id) }
    
    static let all: [Palette] = [
        .init(id: "portal",    name: "Portal",     subtitle: "Obsidian desert",    a1: "#f6e7d8", a2: "#c9a6d8", act: "#ffb88a", ink: "#1a1020"),
        .init(id: "storm",     name: "Storm",      subtitle: "Lightning sea",      a1: "#e8f1ff", a2: "#8fb4e8", act: "#9fd0ff", ink: "#07101c"),
        .init(id: "saturn",    name: "Saturn",     subtitle: "Violet rings",       a1: "#eadcff", a2: "#b58cf5", act: "#d7a8ff", ink: "#120a22"),
        .init(id: "nebula",    name: "Nebula",     subtitle: "Ember clouds",       a1: "#ffe8dd", a2: "#ff9f7a", act: "#ffb089", ink: "#200c08"),
        .init(id: "horizon",   name: "Horizon",    subtitle: "Cliff above clouds", a1: "#eaf2ff", a2: "#86b4dc", act: "#ffb27a", ink: "#0a1424"),
        .init(id: "glacier",   name: "Glacier",    subtitle: "Frozen lake",        a1: "#e6f4ff", a2: "#6fb4e8", act: "#9fd8ff", ink: "#06192b"),
        .init(id: "monolith",  name: "Monolith",   subtitle: "Glass wave",         a1: "#eef3f8", a2: "#8ea3b8", act: "#a8c8e0", ink: "#0b1118"),
        .init(id: "bloom",     name: "Bloom",      subtitle: "Glow branch",        a1: "#f3e8ff", a2: "#a98bdc", act: "#ffd08a", ink: "#160d2a"),
        .init(id: "twinmoons", name: "Twin Moons", subtitle: "Violet dusk",        a1: "#ffe4ea", a2: "#c06ab0", act: "#ff7088", ink: "#2a0b1c"),
        .init(id: "verdant",   name: "Verdant",    subtitle: "Green planet",       a1: "#e0fff4", a2: "#4fd2a0", act: "#7dffc0", ink: "#04180f"),
    ]
}
