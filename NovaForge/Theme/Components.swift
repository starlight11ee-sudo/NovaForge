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

/// Small status pill like the Python UI: green when the step
/// is done/linked, red when it is not.
struct StatusPill: View {
    @Environment(\.colorScheme) private var scheme
    let text: String
    var done: Bool = false

    private var color: Color {
        done ? ThemeManager.mint
             : Color(red: 1.0, green: 0.42, blue: 0.49)
    }

    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .foregroundStyle(scheme == .dark ? color
                             : color.opacity(0.95))
            .padding(.horizontal, 12).padding(.vertical, 5)
            .background(color.opacity(0.16), in: Capsule())
            .overlay(Capsule().strokeBorder(
                color.opacity(0.45), lineWidth: 1))
    }
}

/// Top header like the Python UI: circular nebula logo,
/// NovaForge name, SIGN · INSTALL, and Phone / Apple pills
/// with a green dot when linked/signed in, red when not.
struct AppHeader: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var theme: ThemeManager

    private var appleOK: Bool {
        if case .signedIn = model.apple.phase { return true }
        return false
    }

    var body: some View {
        HStack(spacing: 12) {
            Group {
                if let img = theme.backgroundImage {
                    Image(uiImage: img).resizable().scaledToFill()
                } else {
                    theme.accentColor
                }
            }
            .frame(width: 44, height: 44)
            .clipShape(Circle())
            .overlay(Circle().strokeBorder(
                Color.primary.opacity(0.25), lineWidth: 1))
            VStack(alignment: .leading, spacing: 2) {
                Text("NovaForge")
                    .font(.system(size: 19, weight: .semibold,
                                  design: .serif))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                Text("SIGN · INSTALL")
                    .font(.caption2.weight(.semibold))
                    .tracking(1.6)
                    .foregroundStyle(Color.primary.opacity(0.6))
                    .lineLimit(1)
            }
            // Never let the pills squeeze the name into wrapping
            // ("NovaForg/e"): the title block keeps its natural
            // one-line width and the spacer absorbs the rest.
            .fixedSize(horizontal: true, vertical: false)
            .layoutPriority(1)
            Spacer(minLength: 4)
            HeaderDotPill(label: "Phone", ok: model.deviceConnected)
            HeaderDotPill(label: "Apple", ok: appleOK)
        }
    }
}

struct HeaderDotPill: View {
    let label: String
    let ok: Bool
    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(ok ? ThemeManager.mint
                         : Color(red: 1.0, green: 0.42, blue: 0.49))
                .frame(width: 8, height: 8)
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(Color.primary.opacity(0.85))
        }
        .padding(.horizontal, 11).padding(.vertical, 6)
        .fixedSize(horizontal: true, vertical: false)
        .background(.ultraThinMaterial, in: Capsule())
        .overlay(Capsule().strokeBorder(
            Color.primary.opacity(0.20), lineWidth: 1))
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
