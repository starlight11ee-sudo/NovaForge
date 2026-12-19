import SwiftUI

struct RootView: View {
    @EnvironmentObject var theme: ThemeManager
    @EnvironmentObject var model: AppModel
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        ZStack {
            ThemedBackground()
            TabView {
                AppsView().tabItem { Label("Apps", systemImage: "square.grid.2x2") }
                SignView().tabItem { Label("Sign", systemImage: "signature") }
                AppIDsView().tabItem { Label("App IDs", systemImage: "number") }
                JITView().tabItem { Label("JIT", systemImage: "bolt") }
                AccountView().tabItem { Label("Account", systemImage: "person.crop.circle") }
            }
            .toolbarBackground(.ultraThinMaterial, for: .tabBar)
            .toolbarBackground(.visible, for: .tabBar)
        }
    }
}

/// Shared page scaffold: title + status strip + content on transparent background.
struct Page<Content: View>: View {
    let title: String
    @ViewBuilder var content: () -> Content
    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                ScreenTitle(text: title)
                StatusStrip()
                content()
            }
            .padding(.horizontal, 16).padding(.top, 8).padding(.bottom, 24)
        }
        .scrollContentBackground(.hidden)
    }
}

struct StatusStrip: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        Card(padding: 12) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: icon).foregroundStyle(color)
                    Text(model.message).font(.footnote.weight(.medium)).lineLimit(2)
                    Spacer()
                }
                if model.status == .running {
                    ProgressView(value: model.progress).tint(theme.accent(for: scheme))
                }
            }
        }
    }
    private var icon: String {
        switch model.status {
        case .idle: return "circle.dotted"; case .running: return "arrow.triangle.2.circlepath"
        case .done: return "checkmark.circle.fill"; case .failed: return "exclamationmark.triangle.fill"
        }
    }
    private var color: Color {
        switch model.status {
        case .idle: return .secondary; case .running: return theme.accent(for: scheme)
        case .done: return .green; case .failed: return .red
        }
    }
}

struct DaysLeftBadge: View {
    let days: Int?
    var body: some View {
        let d = days ?? -1
        let c: Color = d < 0 ? .gray : d <= 1 ? .red : d <= 3 ? .orange : .green
        Text(d < 0 ? "–" : d == 0 ? "Expired" : "\(d)d left")
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 9).padding(.vertical, 4)
            .background(c.opacity(0.18), in: Capsule())
            .foregroundStyle(c)
    }
}
