import SwiftUI
import UIKit

/// Nebula artwork behind everything, like the Python UI: dimmed
/// in dark mode, washed with white in light mode.
struct ThemedBackground: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        ZStack {
            scheme == .dark
                ? Color(red: 0.02, green: 0.03, blue: 0.04)
                : Color(red: 0.96, green: 0.97, blue: 0.98)
            if let img = theme.backgroundImage {
                GeometryReader { g in
                    Image(uiImage: img).resizable().scaledToFill()
                        .frame(width: g.size.width,
                               height: g.size.height,
                               alignment: .top)
                        .clipped()
                        .opacity(scheme == .dark ? 0.85 : 0.38)
                }
            }
            LinearGradient(
                colors: scheme == .dark
                    ? [.black.opacity(0.45), .black.opacity(0.20),
                       .black.opacity(0.78)]
                    : [.white.opacity(0.55), .white.opacity(0.70),
                       .white.opacity(0.92)],
                startPoint: .top, endPoint: .bottom)
        }
        .overlay(theme.accentColor
            .opacity(scheme == .dark ? 0.05 : 0.08)
            .ignoresSafeArea())
        .ignoresSafeArea()
        .animation(.easeInOut(duration: 0.3), value: scheme)
    }
}

/// Glass card that adapts to light/dark, like the Python UI cards.
struct Card<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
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
                            .fill(scheme == .dark
                                  ? Color.black.opacity(0.38)
                                  : Color.white.opacity(0.55)))
            }
            .overlay(
                RoundedRectangle(cornerRadius: 28, style: .continuous)
                    .strokeBorder(
                        scheme == .dark ? Color.white.opacity(0.20)
                                        : Color.black.opacity(0.08),
                        lineWidth: 1)
            )
            .shadow(color: .black.opacity(scheme == .dark ? 0.35 : 0.10),
                    radius: 14, y: 8)
    }
}

/// Small status pill ("Done", "Linked", "Pending").
struct StatusPill: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    let text: String
    var done: Bool = false

    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .foregroundStyle(done ? theme.accent(for: scheme)
                                  : Color.primary.opacity(0.75))
            .padding(.horizontal, 12).padding(.vertical, 5)
            .background(
                (done ? theme.accentColor : Color.primary).opacity(0.16),
                in: Capsule())
            .overlay(Capsule().strokeBorder(
                (done ? theme.accentColor : Color.primary).opacity(0.35),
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
                .foregroundStyle(.primary)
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
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.primary)
            .padding(.vertical, 13).padding(.horizontal, 18)
            .frame(maxWidth: .infinity)
            .background(.ultraThinMaterial, in: Capsule())
            .overlay(Capsule().strokeBorder(
                Color.primary.opacity(0.25), lineWidth: 1))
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
            .foregroundStyle(.primary)
            .padding(.vertical, 9).padding(.horizontal, 20)
            .background(.ultraThinMaterial, in: Capsule())
            .overlay(Capsule().strokeBorder(
                Color.primary.opacity(0.25), lineWidth: 1))
            .opacity(enabled ? 1 : 0.4)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
    }
}

struct ScreenTitle: View {
    let text: String
    var body: some View {
        Text(text)
            .font(.system(size: 34, weight: .bold, design: .serif))
            .foregroundStyle(.primary)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// App icon with a letter-avatar fallback when no icon is known.
struct AppIconView: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    let name: String
    var iconData: Data? = nil
    var size: CGFloat = 46

    var body: some View {
        Group {
            if let iconData, let image = UIImage(data: iconData) {
                Image(uiImage: image)
                    .resizable()
                    .scaledToFill()
            } else {
                ZStack {
                    LinearGradient(
                        colors: [theme.accentColor,
                                 theme.accentColor.opacity(0.55)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing)
                    Text(String(name.prefix(1)).uppercased())
                        .font(.system(size: size * 0.42,
                                      weight: .bold, design: .rounded))
                        .foregroundStyle(theme.buttonText(for: scheme))
                }
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.24,
                                    style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: size * 0.24,
                             style: .continuous)
                .strokeBorder(Color.primary.opacity(0.12), lineWidth: 1))
    }
}
