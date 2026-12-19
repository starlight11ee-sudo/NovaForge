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

/// Theme system like the Python UI: each theme is artwork
/// background + logo + matching colours (see Palette). Plus a
/// "none" Normal look (plain white / plain dark, no artwork),
/// a Transparent glass toggle (cards, buttons, dock and tab
/// bar show the background through, like the Python UI), and
/// an optional custom color that overrides the theme accent.
/// Picking a theme returns to that theme's own accent.
final class ThemeManager: ObservableObject {
    /// Palette id, or "none" for the Normal look.
    @Published var themeID: String {
        didSet {
            UserDefaults.standard.set(themeID,
                                      forKey: "novaforge.theme")
        }
    }
    /// Transparent glass surfaces, like the Python UI toggle.
    @Published var transparent: Bool {
        didSet {
            UserDefaults.standard.set(transparent,
                                      forKey: "novaforge.transparent")
        }
    }
    @Published var appearance: AppearanceMode {
        didSet {
            UserDefaults.standard.set(appearance.rawValue,
                                      forKey: "novaforge.appearance")
        }
    }
    /// True only while the user has picked their own color;
    /// it then overrides the theme accent everywhere.
    @Published var customEnabled: Bool {
        didSet {
            UserDefaults.standard.set(customEnabled,
                                      forKey: "novaforge.custom.enabled")
        }
    }
    @Published var customColor: Color {
        didSet { Self.save(customColor) }
    }

    init() {
        let d = UserDefaults.standard
        let savedTheme = d.string(forKey: "novaforge.theme") ?? "nebula"
        themeID = (savedTheme == "none"
                   || Palette.all.contains { $0.id == savedTheme })
            ? savedTheme : "nebula"
        transparent = d.bool(forKey: "novaforge.transparent")
        appearance = AppearanceMode(
            rawValue: d.string(forKey: "novaforge.appearance") ?? "")
            ?? .automatic
        if d.object(forKey: "novaforge.accent.r") != nil {
            // A color was saved by an earlier version, so it
            // was picked explicitly: keep it as the custom
            // color until a theme is picked or Reset is tapped.
            customColor = Color(
                red: d.double(forKey: "novaforge.accent.r"),
                green: d.double(forKey: "novaforge.accent.g"),
                blue: d.double(forKey: "novaforge.accent.b"))
            customEnabled = d.object(
                forKey: "novaforge.custom.enabled") == nil
                ? true
                : d.bool(forKey: "novaforge.custom.enabled")
        } else {
            customColor = Color(red: 0.49, green: 1.0, blue: 0.75)
            customEnabled = false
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

    /// Pick a theme (or "none"): its own accent takes over,
    /// so everything matches the theme again.
    func selectTheme(_ id: String) {
        themeID = id
        customEnabled = false
    }

    /// Back to the theme accent; the custom color is kept
    /// for next time but no longer applied.
    func resetAccent() {
        customEnabled = false
    }

    /// The selected palette, nil for the Normal look.
    var palette: Palette? {
        Palette.all.first { $0.id == themeID }
    }

    var isNormal: Bool { palette == nil }

    /// Artwork behind everything; nil in the Normal look.
    var backgroundImage: UIImage? { palette?.bgImage }

    /// Circular header logo: the theme artwork, like the
    /// Python UI logo per theme.
    var logoImage: UIImage? { palette?.bgImage }

    /// The scheme actually on screen (for the root tint, where
    /// no environment is available yet).
    var effectiveScheme: ColorScheme {
        appearance.preferredScheme
            ?? (UITraitCollection.current.userInterfaceStyle == .dark
                ? .dark : .light)
    }

    // MARK: Theme colours

    /// Neutral accent for the Normal look: system blue.
    private func normalAccent(_ scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.04, green: 0.52, blue: 1.0)
            : Color(red: 0.0, green: 0.48, blue: 1.0)
    }

    /// Main accent: custom color when enabled, else the
    /// theme's own accent (neutral blue in Normal).
    func accentColor(for scheme: ColorScheme) -> Color {
        if customEnabled { return customColor }
        if let palette { return Color(UIColor(hex: palette.act)) }
        return normalAccent(scheme)
    }

    /// Scheme-independent accent for places with no scheme
    /// handy; prefer accentColor(for:).
    var accentColor: Color { accentColor(for: effectiveScheme) }

    /// Gradient start (Python --a1). A custom color replaces
    /// the whole gradient with itself, lightened a touch.
    func gradientStart(for scheme: ColorScheme) -> Color {
        if customEnabled {
            return Color(UIColor(customColor)
                .mixed(with: .white, 0.18))
        }
        if let palette { return Color(UIColor(hex: palette.a1)) }
        return normalAccent(scheme)
    }

    /// Gradient end (Python --a2).
    func gradientEnd(for scheme: ColorScheme) -> Color {
        if customEnabled { return customColor }
        if let palette { return Color(UIColor(hex: palette.a2)) }
        return normalAccent(scheme).opacity(0.75)
    }

    /// Underline / progress glow tone (Python --gold).
    func goldColor(for scheme: ColorScheme) -> Color {
        if customEnabled { return customColor }
        if let palette { return Color(UIColor(hex: palette.gold)) }
        return normalAccent(scheme)
    }

    /// Deep tone for text on the accent gradient (Python
    /// --ink); white on a dark custom color.
    func inkColor(for scheme: ColorScheme) -> Color {
        if customEnabled {
            return luminance(of: customColor) > 0.55
                ? Color.black.opacity(0.85) : .white
        }
        if let palette { return Color(UIColor(hex: palette.ink)) }
        return .white
    }

    private func luminance(of color: Color) -> CGFloat {
        var r: CGFloat = 0, g: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
        UIColor(color).getRed(&r, green: &g, blue: &b, alpha: &a)
        return 0.299 * r + 0.587 * g + 0.114 * b
    }

    /// Light mint for "done / linked" dots, matching the
    /// Python UI --ok. Green/red status meaning never
    /// changes with the theme.
    static let mint = Color(red: 0.56, green: 0.89, blue: 0.74)
    /// Python UI --bd for not-done / failed.
    static let bad = Color(red: 1.0, green: 0.48, blue: 0.53)

    /// Accent for small text/icons. In light mode a pale
    /// theme accent (peach, ice blue) is pulled darker so it
    /// stays readable on the light background. Fills keep
    /// the raw theme/custom color.
    func accent(for scheme: ColorScheme) -> Color {
        let base = accentColor(for: scheme)
        guard scheme == .light else { return base }
        let lum = luminance(of: base)
        guard lum > 0.55 else { return base }
        let t = min(0.45, (lum - 0.45) * 0.9)
        return Color(UIColor(base).mixed(with: .black, t))
    }

    /// Primary button fill: theme gradient is applied by the
    /// button style; this is the solid accent for bars, dots
    /// and pills.
    func buttonFill(for scheme: ColorScheme) -> Color {
        accentColor(for: scheme)
    }

    /// Text on the primary button gradient.
    func buttonText(for scheme: ColorScheme) -> Color {
        inkColor(for: scheme)
    }

    func secondary(for scheme: ColorScheme) -> Color {
        accent(for: scheme).opacity(0.75)
    }

    // MARK: Surfaces (solid vs transparent glass)

    /// Fill laid over the blur (solid) or standing alone
    /// (transparent, background shows through), for cards,
    /// ghost buttons, dock and tab bar.
    func surfaceFill(for scheme: ColorScheme) -> Color {
        if transparent {
            return scheme == .dark
                ? Color.black.opacity(0.10)
                : Color.white.opacity(0.28)
        }
        return scheme == .dark
            ? Color.black.opacity(0.38)
            : Color.white.opacity(0.62)
    }

    /// Text-field fill, a touch stronger than cards so the
    /// field stays obvious in transparent mode.
    func fieldFill(for scheme: ColorScheme) -> Color {
        if transparent {
            return scheme == .dark
                ? Color.white.opacity(0.08)
                : Color.white.opacity(0.45)
        }
        return scheme == .dark
            ? Color.white.opacity(0.10)
            : Color.white.opacity(0.75)
    }

    /// Hairline border for glass surfaces; in transparent
    /// mode it picks up a hint of the theme accent.
    func surfaceBorder(for scheme: ColorScheme) -> Color {
        if transparent {
            return accentColor(for: scheme).opacity(
                scheme == .dark ? 0.35 : 0.30)
        }
        return scheme == .dark
            ? Color.white.opacity(0.20)
            : Color.black.opacity(0.08)
    }
}
