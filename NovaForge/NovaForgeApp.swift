import SwiftUI

@main
struct NovaForgeApp: App {
    init() {
        Diagnostics.install()
        // Ported Device/Sign code logs through NovaLog; persist it.
        NovaLog.handler = { Diagnostics.logDevice($0) }
    }

    @StateObject private var theme = ThemeManager()
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            // No preferredColorScheme here: it fought the
            // window override + RootView's environment pin and
            // the on-screen scheme never followed the selector.
            // ThemeManager.applyAppearance (window override)
            // plus the pin in RootView are the single mechanism.
            RootView()
                .environmentObject(theme)
                .environmentObject(model)
                .tint(theme.accent(for: theme.effectiveScheme))
        }
    }
}
