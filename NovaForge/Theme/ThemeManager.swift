import SwiftUI
import UIKit

/// System / Light / Dark appearance, persisted. System
/// follows the device setting.
enum AppearanceMode: String, CaseIterable, Identifiable {
    case automatic, light, dark
    var id: String { rawValue }
    var title: String {
        switch self {
        case .automatic: return "System"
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
    /// Animated theme background effects (embers, rain,
    /// aurora...), like the Python UI. On by default; the
    /// Normal look never shows them.
    @Published var effectsEnabled: Bool {
        didSet {
            UserDefaults.standard.set(effectsEnabled,
                                      forKey: "novaforge.effects")
        }
    }
    @Published var appearance: AppearanceMode {
        didSet {
            UserDefaults.standard.set(appearance.rawValue,
                                      forKey: "novaforge.appearance")
            applyAppearance()
        }
    }

    /// Force the chosen scheme on every window. Relying on
    /// SwiftUI's preferredColorScheme alone proved unreliable
    /// here: tapping Light/Dark changed the stored value but
    /// the on-screen scheme never followed. The UIKit window
    /// override switches the whole app (SwiftUI environment,
    /// materials, sheets, system controls) immediately, and
    /// Automatic hands control back to the system.
    /// Single entry point for the selector tap: log it (so
    /// Diagnostics proves the tap registered), then set the
    /// value, which persists and applies via didSet.
    func setAppearance(_ mode: AppearanceMode) {
        Diagnostics.logDevice("appearance: \(mode.rawValue)")
        appearance = mode
    }

    func applyAppearance() {
        let style: UIUserInterfaceStyle
        switch appearance {
        case .automatic: style = .unspecified
        case .light: style = .light
        case .dark: style = .dark
        }
        var windows = 0
        for scene in UIApplication.shared.connectedScenes {
            guard let windowScene = scene as? UIWindowScene
            else { continue }
            for window in windowScene.windows {
                window.overrideUserInterfaceStyle = style
                windows += 1
            }
        }
        Diagnostics.logDevice(
            "appearance applied: \(appearance.rawValue) windows=\(windows)")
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
        let savedTheme = d.string(forKey: "novaforge.theme") ?? "glacier"
        themeID = (savedTheme == "none"
                   || Palette.all.contains { $0.id == savedTheme })
            ? savedTheme : "glacier"
        transparent = d.bool(forKey: "novaforge.transparent")
        effectsEnabled = d.object(forKey: "novaforge.effects") == nil
            ? true
            : d.bool(forKey: "novaforge.effects")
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
    /// Python UI logo per theme. Nil in the Normal look,
    /// where the header shows the selected app icon instead.
    var logoImage: UIImage? { palette?.bgImage }

    /// Currently selected app icon (alternate icon name;
    /// nil is the primary Nova icon). Shared state so the
    /// header logo in the Normal look updates the moment
    /// the icon is switched in Account.
    @Published var alternateIconName: String? =
        UIApplication.shared.alternateIconName

    /// Bundled image of the selected app icon. An
    /// alternate name from an older build that no longer
    /// exists falls back to the primary Nova icon.
    var appIconImage: UIImage? {
        if let alternateIconName {
            // Portal/Glacier alternate names from before
            // v0.10.10 map to the renamed Wormhole/Snowflake
            // files, so the header never goes blank while iOS
            // still holds the old selection.
            let fileName: String
            switch alternateIconName {
            case "AppIcon-Portal": fileName = "AppIcon-Wormhole"
            case "AppIcon-Glacier": fileName = "AppIcon-Snowflake"
            default: fileName = alternateIconName
            }
            if let image = UIImage(named: fileName) {
                return image
            }
        }
        return UIImage(named: "AppIcon")
    }

    /// Re-read the icon iOS actually has set.
    func refreshAlternateIcon() {
        alternateIconName =
            UIApplication.shared.alternateIconName
    }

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

    /// Solid primary fill: the theme/custom accent at full
    /// strength in both modes, like the Python UI primary
    /// button (bright accent, dark text). Only a near-white
    /// custom color is deepened a touch in light mode so the
    /// button never reads as white; very dark accents are
    /// lifted a touch in dark mode.
    func primaryFill(for scheme: ColorScheme) -> Color {
        let base = accentColor(for: scheme)
        let lum = luminance(of: base)
        if scheme == .light, lum > 0.85 {
            return Color(UIColor(base).mixed(with: .black, 0.18))
        }
        if scheme == .dark, lum < 0.22 {
            return Color(UIColor(base).mixed(with: .white, 0.22))
        }
        return base
    }

    /// Text on the primary fill, chosen by the fill's own
    /// luminance so it is always readable.
    func primaryText(for scheme: ColorScheme) -> Color {
        luminance(of: primaryFill(for: scheme)) > 0.55
            ? Color.black.opacity(0.85) : .white
    }

    /// Primary gradient like the Python UI button: the
    /// theme's pale tone (a1) sweeping to its secondary
    /// tone (a2) at 135 degrees, solid and bright with dark
    /// ink text (e.g. pale ice to sky blue). A custom color
    /// lightens toward white at the start; Normal is pale
    /// blue to blue.
    func gradientStart(for scheme: ColorScheme) -> Color {
        if customEnabled {
            return Color(UIColor(customColor)
                .mixed(with: .white, 0.45))
        }
        if let palette { return Color(UIColor(hex: palette.a1)) }
        return Color(red: 0.85, green: 0.93, blue: 1.0)
    }

    func gradientEnd(for scheme: ColorScheme) -> Color {
        if customEnabled { return customColor }
        if let palette { return Color(UIColor(hex: palette.a2)) }
        return normalAccent(scheme)
    }

    /// Underline / progress glow tone (Python --gold).
    func goldColor(for scheme: ColorScheme) -> Color {
        if customEnabled { return customColor }
        if let palette { return Color(UIColor(hex: palette.gold)) }
        return normalAccent(scheme)
    }

    /// Text on accent fills (letter tiles, logo tile):
    /// luminance-chosen against the actual fill.
    func inkColor(for scheme: ColorScheme) -> Color {
        if !customEnabled, let palette {
            return Color(UIColor(hex: palette.ink))
        }
        return luminance(of: gradientEnd(for: scheme)) > 0.45
            ? Color.black.opacity(0.85) : .white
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

    /// Scheme-aware status colours: the pale Python mint /
    /// pink read well on dark glass but wash out on light
    /// glass, so light mode uses deep saturated green/red.
    static func ok(for scheme: ColorScheme) -> Color {
        scheme == .dark ? mint
            : Color(red: 0.02, green: 0.46, blue: 0.25)
    }
    static func bad(for scheme: ColorScheme) -> Color {
        scheme == .dark ? bad
            : Color(red: 0.82, green: 0.10, blue: 0.20)
    }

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

    /// Solid accent for bars, dots and pills: same strength
    /// as the primary button fill.
    func buttonFill(for scheme: ColorScheme) -> Color {
        primaryFill(for: scheme)
    }

    /// Text on the primary button.
    func buttonText(for scheme: ColorScheme) -> Color {
        inkColor(for: scheme)
    }

    func secondary(for scheme: ColorScheme) -> Color {
        accent(for: scheme).opacity(0.75)
    }

    // MARK: Surfaces (solid vs transparent glass)

    /// Surface fill (see GlassSurface). Transparent ON is
    /// clear Python-style glass: no blur, just this
    /// low-opacity fill, so the artwork shows through while
    /// text stays readable over the shaded background.
    /// OFF is semi-glass too (stronger fill, no material):
    /// the background colours still show
    /// through a little, like the Python UI cards, instead
    /// of solid opaque.
    func surfaceFill(for scheme: ColorScheme) -> Color {
        // Python --g: rgba(10,14,20,.50), clear mode much
        // lower. No gray material anywhere: the fill itself
        // is blue-black glass, so artwork shows through.
        if scheme == .dark {
            return Color(red: 10 / 255, green: 14 / 255,
                         blue: 20 / 255)
                .opacity(transparent ? 0.34 : 0.52)
        }
        return Color.white.opacity(transparent ? 0.58 : 0.78)
    }

    /// Ghost-button fill: Python --g2 white 9% over the
    /// artwork (clear glass, rim does the work).
    func ghostFill(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color.white.opacity(transparent ? 0.05 : 0.09)
            : Color.white.opacity(transparent ? 0.42 : 0.58)
    }

    /// Faint theme tint in the glass; kept very low so it
    /// never muddies the blue-black fill.
    func surfaceTint(for scheme: ColorScheme) -> Color {
        accentColor(for: scheme).opacity(0.02)
    }

    /// Text-field fill: Python --inp white 6%.
    func fieldFill(for scheme: ColorScheme) -> Color {
        if scheme == .dark {
            return Color.white.opacity(transparent ? 0.06 : 0.08)
        }
        return Color.white.opacity(transparent ? 0.55 : 0.72)
    }

    /// Rim: Python --gb white 15% (20% in clear mode).
    func surfaceBorder(for scheme: ColorScheme) -> Color {
        if scheme == .dark {
            return Color.white.opacity(transparent ? 0.22 : 0.15)
        }
        return transparent
            ? accentColor(for: scheme).opacity(0.30)
            : Color.black.opacity(0.14)
    }
}
