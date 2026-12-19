import SwiftUI
import UIKit

/// Light / Dark / Automatic appearance, persisted. Automatic
/// follows the system setting.
enum AppearanceMode: String, CaseIterable, Identifiable {
    case automatic, light, dark
    var id: String { rawValue }
    var title: String {
        switch self {
        case .automatic: return "Automatic"
        case .light: return "Light"
        case .dark: return "Dark"
        }
    }
    var icon: String {
        switch self {
        case .automatic: return "circle.lefthalf.filled"
        case .light: return "sun.max.fill"
        case .dark: return "moon.fill"
        }
    }
    /// nil = follow the system (Automatic).
    var preferredScheme: ColorScheme? {
        switch self {
        case .automatic: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

/// Python-style nebula look in both light and dark, with the
/// appearance mode above and one custom accent color chosen on
/// the Account page. There are no selectable themes.
final class ThemeManager: ObservableObject {
    @Published var appearance: AppearanceMode {
        didSet {
            UserDefaults.standard.set(appearance.rawValue,
                                      forKey: "novaforge.appearance")
        }
    }
    @Published var accentColor: Color {
        didSet { Self.save(accentColor) }
    }

    init() {
        let d = UserDefaults.standard
        appearance = AppearanceMode(
            rawValue: d.string(forKey: "novaforge.appearance") ?? "")
            ?? .automatic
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

    /// The scheme actually on screen (for the root tint, where no
    /// environment is available yet).
    var effectiveScheme: ColorScheme {
        appearance.preferredScheme
            ?? (UITraitCollection.current.userInterfaceStyle == .dark
                ? .dark : .light)
    }

    private var accentRGB: (CGFloat, CGFloat, CGFloat) {
        var r: CGFloat = 0, g: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
        UIColor(accentColor).getRed(&r, green: &g, blue: &b, alpha: &a)
        return (r, g, b)
    }

    /// Light mint used for "done / linked" dots and the progress
    /// dock, matching the header Phone/Apple dots.
    static let mint = Color(red: 0.24, green: 0.91, blue: 0.65)

    /// Accent for small text/icons only. In light mode a very
    /// pale accent is pulled slightly darker so it stays
    /// readable on the washed background. Fills (buttons, tab
    /// pill, progress bar) always keep the raw custom color,
    /// so a mint choice stays light mint, never dark teal.
    func accent(for scheme: ColorScheme) -> Color {
        guard scheme == .light else { return accentColor }
        let (r, g, b) = accentRGB
        let luminance = 0.299 * r + 0.587 * g + 0.114 * b
        guard luminance > 0.72 else { return accentColor }
        let t: CGFloat = 0.28
        return Color(red: Double(r * (1 - t)),
                     green: Double(g * (1 - t)),
                     blue: Double(b * (1 - t)))
    }

    /// Fill is the custom color exactly as picked.
    func buttonFill(for scheme: ColorScheme) -> Color { accentColor }

    /// Dark text on a light accent, white text on a dark one.
    func buttonText(for scheme: ColorScheme) -> Color {
        let (r, g, b) = accentRGB
        let luminance = 0.299 * r + 0.587 * g + 0.114 * b
        return luminance > 0.55 ? Color.black.opacity(0.85) : .white
    }

    func secondary(for scheme: ColorScheme) -> Color {
        accent(for: scheme).opacity(0.75)
    }
}
