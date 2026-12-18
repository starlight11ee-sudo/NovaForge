import SwiftUI

@main
struct NovaForgeApp: App {
    @StateObject private var state = AppState()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(state)
                .preferredColorScheme(colorScheme)
        }
    }

    private var colorScheme: ColorScheme? {
        switch state.settings.theme {
        case "light": return .light
        case "dark": return .dark
        default: return nil
        }
    }
}
