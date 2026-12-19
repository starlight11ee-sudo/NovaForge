import SwiftUI

enum RootTab: String, CaseIterable, Identifiable {
    case apps, sign, ids, jit, account
    var id: String { rawValue }
    var title: String {
        switch self {
        case .apps: return "Apps"
        case .sign: return "Sign"
        case .ids: return "IDs"
        case .jit: return "JIT"
        case .account: return "Account"
        }
    }
    var icon: String {
        switch self {
        case .apps: return "square.grid.2x2"
        case .sign: return "signature"
        case .ids: return "number"
        case .jit: return "bolt"
        case .account: return "person.crop.circle"
        }
    }
}

struct RootView: View {
    @EnvironmentObject var theme: ThemeManager
    @EnvironmentObject var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    /// The scheme arriving from the system / window. When
    /// the user forces Light or Dark, the whole subtree is
    /// pinned to it below, so every page, card, dock and
    /// the tab bar switch instantly even if the window
    /// override lags a frame.
    @Environment(\.colorScheme) private var systemScheme
    @State private var tab: RootTab = .apps

    private var resolvedScheme: ColorScheme {
        theme.appearance.preferredScheme ?? systemScheme
    }

    var body: some View {
        content
            .environment(\.colorScheme, resolvedScheme)
    }

    private var content: some View {
        ZStack {
            ThemedBackground()
            // No system TabView: even with its bar hidden, iOS
            // drew the tab-bar separator line at the scroll edge
            // when scrolling down. All five pages stay alive in
            // a ZStack (state and scroll position kept); only
            // the selected one is visible and touchable.
            ZStack {
                page(.apps) { AppsView() }
                page(.sign) { SignView() }
                page(.ids) { AppIDsView() }
                page(.jit) { JITView() }
                page(.account) { AccountView() }
            }
            .animation(.easeInOut(duration: 0.2), value: tab)
        }
        .overlay(alignment: .bottom) {
            VStack(spacing: 18) {
                if model.status != .idle {
                    ProgressDock()
                        .transition(.move(edge: .bottom)
                            .combined(with: .opacity))
                }
                LiquidGlassTabBar(selection: $tab)
            }
            .padding(.horizontal, 14)
            .padding(.bottom, 12)
        }
        .animation(.easeInOut(duration: 0.25), value: model.status)
        .onAppear {
            theme.applyAppearance()
            model.appLaunched()
        }
        .onChange(of: scenePhase) { _, phase in
            switch phase {
            case .active:
                theme.applyAppearance()
                model.appBecameActive()
            case .background: model.appWentBackground()
            default: break
            }
        }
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

private extension RootView {
    /// One tab page kept alive in the ZStack: hidden pages keep
    /// their state but are invisible, untouchable and skipped
    /// by VoiceOver.
    @ViewBuilder
    func page<Content: View>(
        _ item: RootTab,
        @ViewBuilder content: () -> Content
    ) -> some View {
        content()
            .opacity(tab == item ? 1 : 0)
            .allowsHitTesting(tab == item)
            .accessibilityHidden(tab != item)
            .zIndex(tab == item ? 1 : 0)
    }
}

/// Floating Liquid Glass tab bar, like the current iOS
/// bars: a frosted glass capsule hovering above the bottom
/// edge, and the selected tab inside a larger clear glass
/// lens pill that overlaps the bar top and bottom, with a
/// bright rim and a slightly enlarged icon and label. The
/// lens slides between tabs with a spring. Frosted in
/// every mode — never fully clear — and the lens itself
/// carries no shadow.
struct LiquidGlassTabBar: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @Binding var selection: RootTab
    @Namespace private var pill

    var body: some View {
        HStack(spacing: 2) {
            ForEach(RootTab.allCases) { item in
                Button {
                    withAnimation(.spring(response: 0.42,
                                          dampingFraction: 0.80)) {
                        selection = item
                    }
                } label: {
                    VStack(spacing: 3) {
                        Image(systemName: item.icon)
                            .font(.system(
                                size: selection == item ? 21 : 19,
                                weight: .semibold))
                        Text(item.title)
                            .font(.caption2.weight(
                                selection == item
                                ? .bold : .semibold))
                            .lineLimit(1)
                    }
                    .foregroundStyle(selection == item
                                     ? theme.accent(for: scheme)
                                     : Color.primary.opacity(0.55))
                    .frame(maxWidth: .infinity)
                    .frame(height: 52)
                    .background {
                        if selection == item {
                            // Glass lens: taller than the bar,
                            // overlapping its top and bottom
                            // edges, frosted fill, bright rim,
                            // inner top highlight, no shadow.
                            Capsule()
                                .fill(.ultraThinMaterial)
                                .overlay(Capsule().fill(
                                    scheme == .dark
                                    ? Color.white.opacity(0.16)
                                    : Color.white.opacity(0.38)))
                                .overlay(Capsule().fill(
                                    theme.accentColor(for: scheme)
                                        .opacity(0.10)))
                                .overlay(Capsule().strokeBorder(
                                    LinearGradient(
                                        colors: [
                                            Color.white.opacity(
                                                scheme == .dark
                                                ? 0.65 : 0.95),
                                            theme.accentColor(
                                                for: scheme)
                                                .opacity(0.45),
                                            Color.white.opacity(0.25)],
                                        startPoint: .top,
                                        endPoint: .bottom),
                                    lineWidth: 1.2))
                                .overlay(
                                    Capsule()
                                        .strokeBorder(
                                            Color.white.opacity(
                                                scheme == .dark
                                                ? 0.28 : 0.55),
                                            lineWidth: 1)
                                        .padding(2.5)
                                        .mask(
                                            LinearGradient(
                                                colors: [.white,
                                                         .clear],
                                                startPoint: .top,
                                                endPoint: .center)))
                                .frame(height: 76)
                                .matchedGeometryEffect(id: "tab-pill",
                                                       in: pill)
                        }
                    }
                    .contentShape(Capsule())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 5)
        .background { GlassSurface(shape: Capsule()) }
        .shadow(color: .black.opacity(scheme == .dark ? 0.45 : 0.18),
                radius: 18, y: 8)
    }
}

/// Bottom progress dock above the tab bar, like the Python UI:
/// status dot, current task, percent and a progress bar.
struct ProgressDock: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme

    private var percent: Int {
        Int((min(max(model.progress, 0), 1) * 100).rounded())
    }

    /// Dot and bar follow the custom theme color, exactly
    /// like the primary buttons; only failure is red.
    private var dotColor: Color {
        switch model.status {
        case .idle: return .secondary
        case .running, .done: return theme.buttonFill(for: scheme)
        case .failed: return .red
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Circle().fill(dotColor).frame(width: 9, height: 9)
                Text(model.message)
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Spacer(minLength: 8)
                Text("\(percent)%")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(Color.primary.opacity(0.85))
            }
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(Color.primary.opacity(0.15))
                    Capsule()
                        .fill(model.status == .failed
                              ? LinearGradient(
                                  colors: [Color.red,
                                           Color.red.opacity(0.7)],
                                  startPoint: .leading,
                                  endPoint: .trailing)
                              : LinearGradient(
                                  colors: [theme.gradientStart(
                                               for: scheme),
                                           theme.goldColor(
                                               for: scheme)],
                                  startPoint: .leading,
                                  endPoint: .trailing))
                        .frame(width: geo.size.width
                               * min(max(model.progress, 0), 1))
                }
            }
            .frame(height: 5)
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
        .background {
            GlassSurface(shape: RoundedRectangle(
                cornerRadius: 24, style: .continuous))
        }
        .shadow(color: .black.opacity(scheme == .dark ? 0.4 : 0.15),
                radius: 16, y: 8)
    }
}

/// Shared page scaffold: serif title + content on the nebula
/// background. Task progress lives in the bottom dock; the
/// bottom padding clears the floating tab bar (and the dock
/// while it is showing).
struct Page<Content: View>: View {
    @EnvironmentObject var model: AppModel
    let title: String
    @ViewBuilder var content: () -> Content
    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                AppHeader()
                ScreenTitle(text: title)
                content()
            }
            .padding(.horizontal, 16).padding(.top, 8)
            .padding(.bottom, model.status == .idle ? 120 : 208)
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
