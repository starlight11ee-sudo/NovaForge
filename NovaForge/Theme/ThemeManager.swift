import SwiftUI

enum AppearanceMode: String, CaseIterable, Identifiable {
    case system, dark, light
    var id: String { rawValue }
    var title: String {
        switch self { case .system: return "System"; case .dark: return "Dark"; case .light: return "Light" }
    }
    var icon: String {
        switch self { case .system: return "circle.lefthalf.filled"; case .dark: return "moon.fill"; case .light: return "sun.max.fill" }
    }
    var scheme: ColorScheme? {
        switch self { case .system: return nil; case .dark: return .dark; case .light: return .light }
    }
}

final class ThemeManager: ObservableObject {
    @Published var mode: AppearanceMode { didSet { UserDefaults.standard.set(mode.rawValue, forKey: "cs.mode") } }
    @Published var paletteID: String { didSet { UserDefaults.standard.set(paletteID, forKey: "cs.palette") } }

    init() {
        let d = UserDefaults.standard
        mode = AppearanceMode(rawValue: d.string(forKey: "cs.mode") ?? "") ?? .system
        paletteID = d.string(forKey: "cs.palette") ?? "portal"
    }

    var palette: Palette { Palette.all.first { $0.id == paletteID } ?? Palette.all[0] }

    /// The scheme actually on screen (used for the root tint, where no environment is available yet).
    var effectiveScheme: ColorScheme {
        mode.scheme ?? (UITraitCollection.current.userInterfaceStyle == .dark ? .dark : .light)
    }

    /// Dark: the pale palette accent. Light: the same hue pulled darker so text stays readable on white.
    func accent(for scheme: ColorScheme) -> Color {
        let base = UIColor(hex: palette.act)
        return scheme == .dark ? Color(uiColor: base)
                               : Color(uiColor: base.mixed(with: UIColor(hex: palette.ink), 0.62))
    }

    /// Fill for primary buttons and the text drawn on it.
    func buttonFill(for scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(uiColor: UIColor(hex: palette.act))
                        : Color(uiColor: UIColor(hex: palette.act).mixed(with: UIColor(hex: palette.ink), 0.5))
    }
    func buttonText(for scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(uiColor: UIColor(hex: palette.ink)) : .white
    }
    func secondary(for scheme: ColorScheme) -> Color {
        Color(uiColor: UIColor(hex: palette.a2).mixed(with: scheme == .dark ? .white : UIColor(hex: palette.ink), 0.35))
    }
}
