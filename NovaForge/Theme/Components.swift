import SwiftUI

/// Artwork behind everything. Dark: dimmed art. Light: art washed with white.
struct ThemedBackground: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        ZStack {
            (scheme == .dark ? Color(red: 0.02, green: 0.03, blue: 0.04) : Color(red: 0.97, green: 0.97, blue: 0.98))
            if let img = theme.palette.bgImage {
                GeometryReader { g in
                    Image(uiImage: img).resizable().scaledToFill()
                        .frame(width: g.size.width, height: g.size.height, alignment: .top)
                        .clipped()
                        .opacity(scheme == .dark ? 0.8 : 0.5)
                }
            }
            LinearGradient(
                colors: scheme == .dark
                    ? [.black.opacity(0.50), .black.opacity(0.22), .black.opacity(0.78)]
                    : [.white.opacity(0.55), .white.opacity(0.72), .white.opacity(0.92)],
                startPoint: .top, endPoint: .bottom)
        }
        .overlay(Color(uiColor: UIColor(hex: theme.palette.act)).opacity(scheme == .dark ? 0.06 : 0.14).ignoresSafeArea())
        .ignoresSafeArea()
        .animation(.easeInOut(duration: 0.35), value: theme.paletteID)
        .animation(.easeInOut(duration: 0.35), value: scheme)
    }
}

/// Frosted glass card that adapts to dark/light.
struct Card<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    var padding: CGFloat = 16
    @ViewBuilder var content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 22, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 22, style: .continuous)
                    .strokeBorder(scheme == .dark ? Color.white.opacity(0.14) : Color.black.opacity(0.08), lineWidth: 1)
            )
            .shadow(color: .black.opacity(scheme == .dark ? 0.35 : 0.08), radius: 14, y: 8)
    }
}

struct PrimaryButtonStyle: ButtonStyle {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(theme.buttonText(for: scheme))
            .padding(.vertical, 12).padding(.horizontal, 18)
            .frame(maxWidth: .infinity)
            .background(theme.buttonFill(for: scheme).opacity(enabled ? 1 : 0.4),
                        in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
    }
}

struct GhostButtonStyle: ButtonStyle {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(theme.accent(for: scheme))
            .padding(.vertical, 12).padding(.horizontal, 18)
            .frame(maxWidth: .infinity)
            .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(theme.accent(for: scheme).opacity(0.35), lineWidth: 1))
            .opacity(enabled ? 1 : 0.4)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
    }
}

struct ScreenTitle: View {
    let text: String
    var body: some View {
        Text(text).font(.system(size: 34, weight: .bold, design: .serif))
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}
