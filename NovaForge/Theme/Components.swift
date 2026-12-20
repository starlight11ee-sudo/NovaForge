import SwiftUI
import UIKit

/// Theme artwork behind everything, like the Python UI.
/// Dark: artwork dimmed under a shade gradient. Light: the
/// artwork stays clearly visible and colourful (only a
/// gentle white veil, stronger at the bottom), never washed
/// out to white; the glass card fills carry text contrast.
/// Normal look: plain white / plain dark, no artwork.
struct ThemedBackground: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion)
    private var reduceMotion

    private var baseColor: Color {
        if theme.isNormal {
            return scheme == .dark
                ? Color(red: 0.05, green: 0.05, blue: 0.06)
                : Color.white
        }
        if scheme == .dark {
            return Color(red: 0.02, green: 0.03, blue: 0.04)
        }
        // Light tint of the theme's own tone under the art.
        if let palette = theme.palette {
            return Color(UIColor(hex: palette.a1)
                .mixed(with: .white, 0.45))
        }
        return Color.white
    }

    /// Effects run only with a theme (never in the Normal
    /// look) and only while the Account toggle is on.
    private var effectsActive: Bool {
        theme.effectsEnabled && !theme.isNormal
    }

    var body: some View {
        Group {
            if effectsActive && !reduceMotion {
                // One 30fps clock drives the artwork breathe
                // and the effects Canvas together.
                TimelineView(.animation(minimumInterval: 1.0 / 30.0)) {
                    timeline in
                    background(
                        time: timeline.date
                            .timeIntervalSinceReferenceDate)
                }
            } else if effectsActive {
                // Reduce Motion: one frozen frame, like the
                // Python prefers-reduced-motion rule.
                background(time: 17)
            } else {
                background(time: nil)
            }
        }
        .ignoresSafeArea()
        .animation(.easeInOut(duration: 0.3), value: scheme)
        .animation(.easeInOut(duration: 0.3), value: theme.themeID)
    }

    /// Artwork breathe like the Python UI: scale 1 -> 1.07
    /// and a slight rise over 24s, then back (48s cycle).
    private func breathe(_ time: Double?) -> Double {
        guard let time else { return 0 }
        let phase = time / 48 - floor(time / 48)
        return 0.5 - 0.5 * cos(2 * Double.pi * phase)
    }

    @ViewBuilder
    private func background(time: Double?) -> some View {
        ZStack {
            baseColor
            if let img = theme.backgroundImage {
                GeometryReader { g in
                    let b = breathe(time)
                    Image(uiImage: img).resizable().scaledToFill()
                        .frame(width: g.size.width,
                               height: g.size.height,
                               alignment: .top)
                        .clipped()
                        .saturation(scheme == .dark ? 1.0 : 0.92)
                        .opacity(scheme == .dark ? 0.85 : 0.68)
                        .scaleEffect(1 + 0.07 * b)
                        .offset(y: -0.015 * g.size.height * b)
                        .allowsHitTesting(false)
                }
            }
            if !theme.isNormal {
                LinearGradient(
                    colors: scheme == .dark
                        ? [.black.opacity(0.50), .black.opacity(0.22),
                           .black.opacity(0.78)]
                        : [.white.opacity(0.16), .white.opacity(0.26),
                           .white.opacity(0.48)],
                    startPoint: .top, endPoint: .bottom)
                    .allowsHitTesting(false)
            }
            if let time, let palette = theme.palette {
                ThemeEffectsView(palette: palette,
                                 time: time,
                                 scheme: scheme)
            }
        }
    }
}

/// Glass surface shared by cards, ghost buttons, dock and
/// tab bar, matched to the Python UI CSS: blue-black fill
/// rgba(10,14,20,.52) (clearer when Transparent is on),
/// a white highlight gradient fading by 44% at the top,
/// and a 1px white 15% rim. No system material: that
/// rendered as opaque gray and hid the artwork. Ghost
/// buttons use the lighter Python --g2 fill instead.
/// Decorative only: never intercepts taps.
struct GlassSurface<S: InsettableShape>: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    let shape: S
    var ghost: Bool = false

    var body: some View {
        ZStack {
            shape.fill(ghost ? theme.ghostFill(for: scheme)
                             : theme.surfaceFill(for: scheme))
            if !ghost {
                shape.fill(theme.surfaceTint(for: scheme))
            }
            // Python --hl highlight.
            shape.fill(LinearGradient(
                stops: [
                    .init(color: Color.white.opacity(
                        scheme == .dark ? 0.13 : 0.22),
                          location: 0),
                    .init(color: Color.white.opacity(0),
                          location: 0.44)],
                startPoint: .topLeading, endPoint: .bottom))
        }
        .overlay(shape.strokeBorder(
            theme.surfaceBorder(for: scheme), lineWidth: 1))
        .allowsHitTesting(false)
    }
}

/// Glass card that adapts to theme, light/dark and the
/// transparent toggle, like the Python UI cards.
struct Card<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    var padding: CGFloat = 18
    @ViewBuilder var content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                GlassSurface(shape: RoundedRectangle(
                    cornerRadius: 30, style: .continuous))
            }
            .shadow(color: .black.opacity(scheme == .dark ? 0.52 : 0.12),
                    radius: 17, y: 14)
    }
}

/// Text-field background matching the glass surfaces, with
/// a theme-accent border.
struct GlassField: ViewModifier {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme

    func body(content: Content) -> some View {
        content
            .background(
                RoundedRectangle(cornerRadius: 14,
                                 style: .continuous)
                    .fill(theme.fieldFill(for: scheme)))
            .overlay(
                RoundedRectangle(cornerRadius: 14,
                                 style: .continuous)
                    .strokeBorder(
                        theme.accentColor(for: scheme)
                            .opacity(0.35),
                        lineWidth: 1))
    }
}

extension View {
    func glassField() -> some View { modifier(GlassField()) }
}

/// Small status pill like the Python UI: green when the step
/// is done/linked, red when it is not. Status colours never
/// follow the theme.
struct StatusPill: View {
    @Environment(\.colorScheme) private var scheme
    let text: String
    var done: Bool = false

    private var color: Color {
        done ? ThemeManager.ok(for: scheme)
             : ThemeManager.bad(for: scheme)
    }

    var body: some View {
        Text(text)
            .font(.caption.weight(.bold))
            .foregroundStyle(color)
            .padding(.horizontal, 12).padding(.vertical, 5)
            .background(color.opacity(
                scheme == .dark ? 0.16 : 0.14), in: Capsule())
            .overlay(Capsule().strokeBorder(
                color.opacity(scheme == .dark ? 0.45 : 0.65),
                lineWidth: 1))
    }
}

/// Top header like the Python UI: circular theme logo,
/// NovaForge name, SIGN · INSTALL, and Phone / Apple pills
/// with a green dot when linked/signed in, red when not.
/// The logo ring and pill borders follow the theme accent.
struct AppHeader: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme

    private var appleOK: Bool {
        if case .signedIn = model.apple.phase { return true }
        return false
    }

    var body: some View {
        HStack(spacing: 12) {
            Group {
                if let img = theme.logoImage {
                    Image(uiImage: img).resizable().scaledToFill()
                } else if let icon = theme.appIconImage {
                    // Normal look: the selected app icon,
                    // matching the Home Screen.
                    Image(uiImage: icon).resizable().scaledToFill()
                } else {
                    // Fallback if the icon image is missing:
                    // neutral letter tile.
                    ZStack {
                        LinearGradient(
                            colors: [theme.gradientStart(for: scheme),
                                     theme.gradientEnd(for: scheme)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing)
                        Text("N")
                            .font(.system(size: 20, weight: .bold,
                                          design: .rounded))
                            .foregroundStyle(theme.inkColor(for: scheme))
                    }
                }
            }
            .frame(width: 44, height: 44)
            .clipShape(Circle())
            .allowsHitTesting(false)
            .overlay(Circle().strokeBorder(
                theme.accentColor(for: scheme).opacity(0.55),
                lineWidth: 1))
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
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    let label: String
    let ok: Bool
    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(ok ? ThemeManager.ok(for: scheme)
                         : ThemeManager.bad(for: scheme))
                .frame(width: 9, height: 9)
                .overlay(Circle().strokeBorder(
                    Color.white.opacity(
                        scheme == .dark ? 0.25 : 0.7),
                    lineWidth: 1))
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(Color.primary.opacity(0.85))
        }
        .padding(.horizontal, 11).padding(.vertical, 6)
        .fixedSize(horizontal: true, vertical: false)
        .background { GlassSurface(shape: Capsule()) }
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

/// Primary button like the Python UI: solid bright
/// a1-to-a2 gradient at 135 degrees, dark ink text,
/// inset top highlight, soft accent glow. Never washed
/// or transparent; disabled only dims a little.
struct PrimaryButtonStyle: ButtonStyle {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 15, weight: .bold))
            .foregroundStyle(theme.buttonText(for: scheme))
            .padding(.horizontal, 18)
            .frame(maxWidth: .infinity, minHeight: 48)
            .background(
                LinearGradient(
                    colors: [theme.gradientStart(for: scheme),
                             theme.gradientEnd(for: scheme)],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing)
                    .opacity(enabled ? 0.97 : 0.60),
                in: Capsule())
            .overlay(Capsule().strokeBorder(
                LinearGradient(
                    colors: [Color.white.opacity(0.65),
                             Color.black.opacity(0.18)],
                    startPoint: .top, endPoint: .bottom),
                lineWidth: 1))
            .overlay(Capsule().fill(
                Color.black.opacity(
                    configuration.isPressed ? 0.12 : 0)))
            .shadow(color: theme.gradientStart(for: scheme)
                        .opacity(0.28),
                    radius: 13, y: 10)
            .contentShape(Capsule())
            .scaleEffect(configuration.isPressed ? 0.96 : 1)
            .animation(.easeOut(duration: 0.15),
                       value: configuration.isPressed)
    }
}

/// Secondary button: clear glass (Python --g2) with a rim,
/// same height and radius as the primary button.
struct GhostButtonStyle: ButtonStyle {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.primary)
            .padding(.horizontal, 18)
            .frame(maxWidth: .infinity, minHeight: 48)
            .background { GlassSurface(shape: Capsule(), ghost: true) }
            .overlay(Capsule().fill(
                Color.primary.opacity(
                    configuration.isPressed ? 0.08 : 0)))
            .shadow(color: .black.opacity(
                        scheme == .dark ? 0.30 : 0.10),
                    radius: 8, y: 4)
            .contentShape(Capsule())
            .opacity(enabled ? 1 : 0.4)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .animation(.easeOut(duration: 0.15),
                       value: configuration.isPressed)
    }
}

/// Small pill button (Re-pair, Switch) that does not stretch.
struct SmallPillButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.primary)
            .padding(.vertical, 9).padding(.horizontal, 16)
            .background { GlassSurface(shape: Capsule(), ghost: true) }
            .opacity(enabled ? 1 : 0.4)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
    }
}

/// Serif page title with the Python UI accent underline:
/// a short gold bar fading out under the title.
struct ScreenTitle: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    let text: String
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(text)
                .font(.system(size: 34, weight: .bold, design: .serif))
                .foregroundStyle(.primary)
            Capsule()
                .fill(LinearGradient(
                    colors: [theme.goldColor(for: scheme),
                             theme.goldColor(for: scheme).opacity(0)],
                    startPoint: .leading, endPoint: .trailing))
                .frame(width: 70, height: 2.5)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// App icon with a letter-avatar fallback when no icon is
/// known. The letter tile uses the theme gradient with ink
/// text, like the Python UI icons.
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
                        colors: [theme.gradientStart(for: scheme),
                                 theme.gradientEnd(for: scheme)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing)
                    Text(String(name.prefix(1)).uppercased())
                        .font(.system(size: size * 0.42,
                                      weight: .bold, design: .rounded))
                        .foregroundStyle(theme.inkColor(for: scheme))
                }
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.24,
                                    style: .continuous))
        .allowsHitTesting(false)
        .overlay(
            RoundedRectangle(cornerRadius: size * 0.24,
                             style: .continuous)
                .strokeBorder(Color.primary.opacity(0.12), lineWidth: 1))
    }
}

/// Glass segmented control matching the appearance
/// selector: frosted glass track, sliding lens pill with
/// accent tint and rim, full-size tap targets. Replaces
/// the system segmented picker, whose flat white segments
/// clashed with the theme glass in light mode.
struct GlassSegmented<Option: Hashable>: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    let options: [(label: String, value: Option)]
    @Binding var selection: Option

    private var selectedIndex: Int {
        options.firstIndex { $0.value == selection } ?? 0
    }

    var body: some View {
        GeometryReader { geo in
            let segment = geo.size.width
                / CGFloat(max(options.count, 1))
            ZStack(alignment: .topLeading) {
                GlassSurface(shape: Capsule())
                    .frame(height: 44)
                    .allowsHitTesting(false)
                lens
                    .frame(width: segment - 8, height: 36)
                    .offset(x: segment
                                * CGFloat(selectedIndex) + 4,
                            y: 4)
                    .allowsHitTesting(false)
                HStack(spacing: 0) {
                    ForEach(Array(options.enumerated()),
                            id: \.offset) { _, option in
                        Button {
                            withAnimation(.spring(
                                response: 0.42,
                                dampingFraction: 0.80)) {
                                selection = option.value
                            }
                        } label: {
                            Text(option.label)
                                .font(.subheadline.weight(
                                    selection == option.value
                                    ? .bold : .semibold))
                                .lineLimit(1)
                                .minimumScaleFactor(0.8)
                                .foregroundStyle(
                                    selection == option.value
                                    ? theme.accent(for: scheme)
                                    : Color.primary.opacity(0.55))
                                .frame(width: segment, height: 44)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .frame(height: 44)
    }

    private var lens: some View {
        Capsule()
            .fill(scheme == .dark
                  ? Color.white.opacity(0.09)
                  : Color.white.opacity(0.65))
            .overlay(Capsule().fill(
                theme.accentColor(for: scheme).opacity(0.14)))
            .overlay(Capsule().strokeBorder(
                LinearGradient(
                    colors: [
                        Color.white.opacity(
                            scheme == .dark ? 0.60 : 0.95),
                        theme.accentColor(for: scheme)
                            .opacity(0.45),
                        Color.white.opacity(0.25)],
                    startPoint: .top, endPoint: .bottom),
                lineWidth: 1.2))
    }
}
