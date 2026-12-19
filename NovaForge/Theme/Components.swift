import SwiftUI

/// Dark nebula artwork behind everything, like the Python UI.
struct ThemedBackground: View {
    @EnvironmentObject var theme: ThemeManager

    var body: some View {
        ZStack {
            Color(red: 0.02, green: 0.03, blue: 0.04)
            if let img = theme.backgroundImage {
                GeometryReader { g in
                    Image(uiImage: img).resizable().scaledToFill()
                        .frame(width: g.size.width, height: g.size.height,
                               alignment: .top)
                        .clipped()
                        .opacity(0.85)
                }
            }
            LinearGradient(
                colors: [.black.opacity(0.45), .black.opacity(0.20),
                         .black.opacity(0.78)],
                startPoint: .top, endPoint: .bottom)
        }
        .overlay(theme.accentColor.opacity(0.05).ignoresSafeArea())
        .ignoresSafeArea()
    }
}

/// Dark glass card with a pale outline, like the Python UI cards.
struct Card<Content: View>: View {
    var padding: CGFloat = 16
    @ViewBuilder var content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                RoundedRectangle(cornerRadius: 28, style: .continuous)
                    .fill(.ultraThinMaterial)
                    .overlay(
                        RoundedRectangle(cornerRadius: 28,
                                         style: .continuous)
                            .fill(Color.black.opacity(0.38)))
            }
            .overlay(
                RoundedRectangle(cornerRadius: 28, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.20), lineWidth: 1)
            )
            .shadow(color: .black.opacity(0.35), radius: 14, y: 8)
    }
}

/// Small status pill ("Done", "Linked", "Pending").
struct StatusPill: View {
    @EnvironmentObject var theme: ThemeManager
    let text: String
    var done: Bool = false

    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .foregroundStyle(done ? theme.accentColor : Color.white.opacity(0.75))
            .padding(.horizontal, 12).padding(.vertical, 5)
            .background(
                (done ? theme.accentColor : Color.white).opacity(0.16),
                in: Capsule())
            .overlay(Capsule().strokeBorder(
                (done ? theme.accentColor : Color.white).opacity(0.35),
                lineWidth: 1))
    }
}

/// Header row of an Account step card: serif title + status pill.
struct StepHeader: View {
    let title: String
    let pill: String
    var done: Bool = false

    var body: some View {
        HStack {
            Text(title)
                .font(.system(size: 21, weight: .semibold, design: .serif))
                .foregroundStyle(.white)
            Spacer()
            StatusPill(text: pill, done: done)
        }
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
            .padding(.vertical, 13).padding(.horizontal, 18)
            .frame(maxWidth: .infinity)
            .background(theme.buttonFill(for: scheme)
                            .opacity(enabled ? 1 : 0.4),
                        in: Capsule())
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
    }
}

struct GhostButtonStyle: ButtonStyle {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.white)
            .padding(.vertical, 13).padding(.horizontal, 18)
            .frame(maxWidth: .infinity)
            .background(.ultraThinMaterial, in: Capsule())
            .overlay(Capsule().strokeBorder(
                Color.white.opacity(0.35), lineWidth: 1))
            .opacity(enabled ? 1 : 0.4)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
    }
}

/// Small pill button (Re-pair, Switch) that does not stretch.
struct SmallPillButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.white)
            .padding(.vertical, 9).padding(.horizontal, 20)
            .background(.ultraThinMaterial, in: Capsule())
            .overlay(Capsule().strokeBorder(
                Color.white.opacity(0.35), lineWidth: 1))
            .opacity(enabled ? 1 : 0.4)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
    }
}

struct ScreenTitle: View {
    let text: String
    var body: some View {
        Text(text)
            .font(.system(size: 34, weight: .bold, design: .serif))
            .foregroundStyle(.white)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}
