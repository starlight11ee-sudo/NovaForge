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
            RootView()
                .environmentObject(theme)
                .environmentObject(model)
                .preferredColorScheme(theme.appearance.preferredScheme)
                .tint(theme.accent(for: theme.effectiveScheme))
        }
    }
}
