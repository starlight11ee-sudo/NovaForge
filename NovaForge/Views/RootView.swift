import SwiftUI

struct RootView: View {
    @EnvironmentObject var theme: ThemeManager
    @EnvironmentObject var model: AppModel

    var body: some View {
        ZStack {
            ThemedBackground()
            TabView {
                AppsView().tabItem { Label("Apps", systemImage: "square.grid.2x2") }
                SignView().tabItem { Label("Sign", systemImage: "signature") }
                AppIDsView().tabItem { Label("IDs", systemImage: "number") }
                JITView().tabItem { Label("JIT", systemImage: "bolt") }
                AccountView().tabItem { Label("Account", systemImage: "person.crop.circle") }
            }
            .toolbarBackground(.ultraThinMaterial, for: .tabBar)
            .toolbarBackground(.visible, for: .tabBar)
        }
        .overlay(alignment: .bottom) {
            if model.status != .idle {
                ProgressDock()
                    .padding(.horizontal, 14)
                    .padding(.bottom, 86)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.easeInOut(duration: 0.25), value: model.status)
        // Automatic revoke prompt: appears by itself when another
        // tool's certificate blocks signing (Apple code 7460).
        // There is no revoke button anywhere in the UI.
        .confirmationDialog(
            "Another tool's certificate is blocking signing",
            isPresented: $model.showRevokePrompt,
            titleVisibility: .visible
        ) {
            Button("Revoke and create new certificate",
                   role: .destructive) {
                model.revokeCertificates()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Apple will not issue NovaForge a certificate because this team already holds the maximum (code 7460). Revoking frees a slot and NovaForge creates a fresh certificate. Apps signed with the current certificates will stop working until they are re-signed.")
        }
    }
}

/// Bottom progress dock above the tab bar, like the Python UI:
/// status dot, current task, percent and a progress bar.
struct ProgressDock: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var theme: ThemeManager

    private var percent: Int {
        Int((min(max(model.progress, 0), 1) * 100).rounded())
    }

    private var dotColor: Color {
        switch model.status {
        case .idle: return .secondary
        case .running: return theme.accentColor
        case .done: return .green
        case .failed: return .red
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Circle().fill(dotColor).frame(width: 9, height: 9)
                Text(model.message)
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.white)
                    .lineLimit(1)
                Spacer(minLength: 8)
                Text("\(percent)%")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.85))
            }
            ProgressView(value: min(max(model.progress, 0), 1))
                .tint(theme.accentColor)
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
        .background {
            RoundedRectangle(cornerRadius: 24, style: .continuous)
                .fill(.ultraThinMaterial)
                .overlay(
                    RoundedRectangle(cornerRadius: 24, style: .continuous)
                        .fill(Color.black.opacity(0.42)))
        }
        .overlay(
            RoundedRectangle(cornerRadius: 24, style: .continuous)
                .strokeBorder(Color.white.opacity(0.20), lineWidth: 1))
        .shadow(color: .black.opacity(0.4), radius: 16, y: 8)
    }
}

/// Shared page scaffold: serif title + content on the nebula
/// background. Task progress lives in the bottom dock.
struct Page<Content: View>: View {
    let title: String
    @ViewBuilder var content: () -> Content
    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                ScreenTitle(text: title)
                content()
            }
            .padding(.horizontal, 16).padding(.top, 8)
            .padding(.bottom, 110)
        }
        .scrollContentBackground(.hidden)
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
