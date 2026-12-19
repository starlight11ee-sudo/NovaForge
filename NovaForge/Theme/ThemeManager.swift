import SwiftUI
import UIKit

/// NovaForge always uses the dark nebula look of the original
/// Python UI. The only customization is the accent color, chosen
/// with a color picker on the Account page and persisted here.
final class ThemeManager: ObservableObject {
    @Published var accentColor: Color {
        didSet { Self.save(accentColor) }
    }

    init() {
        let d = UserDefaults.standard
        if d.object(forKey: "novaforge.accent.r") != nil {
            accentColor = Color(
                red: d.double(forKey: "novaforge.accent.r"),
                green: d.double(forKey: "novaforge.accent.g"),
                blue: d.double(forKey: "novaforge.accent.b"))
        } else {
            // Mint, like the step numbers in the Python UI.
            accentColor = Color(red: 0.49, green: 1.0, blue: 0.75)
        }
    }

    private static func save(_ color: Color) {
        var r: CGFloat = 0, g: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
        UIColor(color).getRed(&r, green: &g, blue: &b, alpha: &a)
        let d = UserDefaults.standard
        d.set(Double(r), forKey: "novaforge.accent.r")
        d.set(Double(g), forKey: "novaforge.accent.g")
        d.set(Double(b), forKey: "novaforge.accent.b")
    }

    func resetAccent() {
        accentColor = Color(red: 0.49, green: 1.0, blue: 0.75)
    }

    /// Fixed nebula artwork; there are no selectable themes.
    var backgroundImage: UIImage? { ArtStore.background("nebula") }

    // Kept for existing call sites; the app is always dark.
    func accent(for scheme: ColorScheme) -> Color { accentColor }

    func buttonFill(for scheme: ColorScheme) -> Color { accentColor }

    /// Dark text on a light accent, white text on a dark one.
    func buttonText(for scheme: ColorScheme) -> Color {
        var r: CGFloat = 0, g: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
        UIColor(accentColor).getRed(&r, green: &g, blue: &b, alpha: &a)
        let luminance = 0.299 * r + 0.587 * g + 0.114 * b
        return luminance > 0.55 ? Color.black.opacity(0.85) : .white
    }

    func secondary(for scheme: ColorScheme) -> Color {
        accentColor.opacity(0.75)
    }
}
