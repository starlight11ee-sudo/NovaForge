import SwiftUI
import UIKit

/// Account page like the Python UI: numbered steps 1 Pair,
/// 2 Apple ID, 3 Phone link, then appearance (System /
/// Light / Dark), the theme picker, transparent glass and
/// the custom color picker. No revoke button.
struct AccountView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @State private var copiedPassword = false
    @State private var showLog = false
    @State private var showDiag = false
    /// The theme picker stays hidden behind its row until asked
    /// for; the choice is remembered.
    @AppStorage("themePickerShown") private var showThemes = false

    private var currentThemeName: String {
        if theme.isNormal { return "Normal" }
        return Palette.all.first { $0.id == theme.themeID }?.name
            ?? "Theme"
    }

    private var appleSignedIn: Bool {
        if case .signedIn = model.apple.phase { return true }
        return false
    }

    var body: some View {
        Page(title: "Account") {
            StepRow(number: 1, done: model.pairing.record != nil) {
                PairingCard(pairing: model.pairing)
            }
            StepRow(number: 2, done: appleSignedIn) {
                AppleIDCard(apple: model.apple)
            }
            StepRow(number: 3, done: model.deviceConnected,
                    isLast: true) {
                TunnelCard(wg: model.engine.wg)
            }

            Card {
                VStack(alignment: .leading, spacing: 12) {
                    Text("LiveContainer")
                        .font(.system(size: 19, weight: .semibold,
                                      design: .serif))
                        .foregroundStyle(.primary)
                    Text("One tap sends your certificate straight "
                         + "into LiveContainer. No file, no password.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Button("Add to LiveContainer") {
                        model.addToLiveContainer()
                    }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(model.busy)
                    Button("Save .p12 to Files") {
                        model.saveP12ToFiles()
                    }
                    .buttonStyle(GhostButtonStyle())
                    .disabled(model.busy)
                    Button("Save pairing.plist to Files") {
                        model.savePairingToFiles()
                    }
                    .buttonStyle(GhostButtonStyle())
                    .disabled(model.busy)
                    if let password = model.p12Password {
                        Divider()
                        HStack(spacing: 12) {
                            Text("File")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text("NovaForge-Certificate.p12")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                                .multilineTextAlignment(.trailing)
                        }
                        Divider()
                        HStack(spacing: 12) {
                            Text("Password")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text(password)
                                .font(.system(size: 14,
                                              weight: .semibold,
                                              design: .monospaced))
                                .foregroundStyle(.primary)
                                .multilineTextAlignment(.trailing)
                                .textSelection(.enabled)
                            Button(copiedPassword ? "Copied" : "Copy") {
                                UIPasteboard.general.string = password
                                copiedPassword = true
                                Task {
                                    try? await Task.sleep(
                                        nanoseconds: 1_600_000_000)
                                    copiedPassword = false
                                }
                            }
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(theme.inkColor(for: scheme))
                            .padding(.horizontal, 16)
                            .padding(.vertical, 9)
                            .background(
                                LinearGradient(
                                    colors: [theme.gradientStart(for: scheme),
                                             theme.gradientEnd(for: scheme)],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing),
                                in: Capsule())
                            .contentShape(Capsule())
                        }
                    }
                }
            }

            Card {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Appearance")
                        .font(.system(size: 19, weight: .semibold,
                                      design: .serif))
                        .foregroundStyle(.primary)
                    AppearanceSelector()

                    Button {
                        withAnimation(.easeInOut(duration: 0.25)) {
                            showThemes.toggle()
                        }
                    } label: {
                        HStack(spacing: 8) {
                            Text("Theme")
                                .font(.system(size: 19,
                                              weight: .semibold,
                                              design: .serif))
                                .foregroundStyle(.primary)
                            Text(currentThemeName)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text(showThemes ? "Hide" : "Show")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Image(systemName: showThemes
                                  ? "chevron.up" : "chevron.down")
                                .font(.system(size: 13,
                                              weight: .semibold))
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .padding(.top, 4)
                    if showThemes {
                        LazyVGrid(
                            columns: [GridItem(.flexible(), spacing: 10),
                                      GridItem(.flexible(), spacing: 10)],
                            spacing: 10
                        ) {
                            ForEach(Palette.all) { palette in
                                ThemeChip(palette: palette)
                            }
                            NormalChip()
                        }
                    }

                    Toggle("Transparent", isOn: $theme.transparent)
                        .font(.subheadline)
                        .foregroundStyle(.primary)
                    Text("On: clear glass, artwork shows through. Off: semi-glass, background colours still show a little, like the Python UI.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Toggle("Effects", isOn: $theme.effectsEnabled)
                        .font(.subheadline)
                        .foregroundStyle(.primary)
                    Text("Animated background for each theme, like the Python UI: embers, rain, aurora and more. Off: still artwork. The Normal look has no effects.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    ColorPicker(
                        "Custom color",
                        selection: Binding(
                            get: { theme.customColor },
                            set: { theme.customColor = $0
                                   theme.customEnabled = true }),
                        supportsOpacity: false)
                        .font(.subheadline)
                        .foregroundStyle(.primary)
                    Text(theme.customEnabled
                         ? "Your custom color is overriding the theme accent."
                         : "Pick a color to override the theme accent. Picking a theme returns to its own color.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Button("Reset color") { theme.resetAccent() }
                        .buttonStyle(GhostButtonStyle())
                        .disabled(!theme.customEnabled)
                }
            }

            AppIconCard()

            Button("Activity log (\(model.log.count))") { showLog = true }
                .buttonStyle(GhostButtonStyle())
            Button("Diagnostics (crash, pairing & device log)") {
                showDiag = true
            }
            .buttonStyle(GhostButtonStyle())
        }
        .sheet(isPresented: $showLog) { LogView() }
        .sheet(isPresented: $showDiag) { DiagnosticsView() }
    }
}

/// System / Light / Dark selector: a frosted glass
/// track with a sliding glass lens pill on the chosen
/// mode, like the bottom tab bar. The lens is a plain
/// offset view behind the segments (never hit-testable),
/// and every segment is a full-size tap target, so a tap
/// anywhere on System / Light / Dark registers.
struct AppearanceSelector: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme

    private var selectedIndex: Int {
        AppearanceMode.allCases.firstIndex(of: theme.appearance) ?? 0
    }

    var body: some View {
        GeometryReader { geo in
            let segment = geo.size.width / 3
            ZStack(alignment: .topLeading) {
                // Track
                GlassSurface(shape: Capsule())
                    .frame(height: 50)
                    .allowsHitTesting(false)
                // Sliding lens, centred on the track.
                lens
                    .frame(width: segment - 8, height: 42)
                    .offset(x: segment * CGFloat(selectedIndex) + 4,
                            y: 4)
                    .allowsHitTesting(false)
                HStack(spacing: 0) {
                    ForEach(AppearanceMode.allCases) { mode in
                        Button {
                            withAnimation(.spring(response: 0.42,
                                                  dampingFraction: 0.80)) {
                                theme.setAppearance(mode)
                            }
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: mode.icon)
                                    .font(.system(size: 14,
                                                  weight: .semibold))
                                Text(mode.title)
                                    .font(.subheadline.weight(
                                        theme.appearance == mode
                                        ? .bold : .semibold))
                                    .lineLimit(1)
                            }
                            .foregroundStyle(
                                theme.appearance == mode
                                ? theme.accent(for: scheme)
                                : Color.primary.opacity(0.55))
                            .frame(width: segment, height: 50)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .frame(height: 50)
    }

    private var lens: some View {
        Capsule()
            .fill(scheme == .dark
                  ? Color.white.opacity(0.09)
                  : Color.white.opacity(0.55))
            .overlay(Capsule().fill(
                theme.accentColor(for: scheme).opacity(0.12)))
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

/// Numbered step with the vertical connector line, like the
/// Python UI steps column.
struct StepRow<Content: View>: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    let number: Int
    /// Green circle when the step is done, red when not,
    /// like the Python UI steps column.
    var done: Bool = false
    var isLast: Bool = false
    @ViewBuilder var content: () -> Content

    private var circleColor: Color {
        done ? ThemeManager.ok(for: scheme)
             : ThemeManager.bad(for: scheme)
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text("\(number)")
                .font(.headline.weight(.bold))
                .foregroundStyle(scheme == .light
                                 ? Color.white
                                 : done
                                 ? Color(red: 0.02, green: 0.16,
                                         blue: 0.11)
                                 : Color.white)
                .frame(width: 44, height: 44)
                .background(circleColor, in: Circle())
            content()
        }
        .background(alignment: .topLeading) {
            if !isLast {
                Rectangle()
                    .fill(LinearGradient(
                        colors: [theme.gradientStart(for: scheme),
                                 theme.gradientEnd(for: scheme)],
                        startPoint: .top, endPoint: .bottom)
                        .opacity(0.55))
                    .frame(width: 2)
                    .padding(.leading, 21)
                    .padding(.top, 44)
                    .padding(.bottom, -14)
            }
        }
    }
}

struct LogView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        NavigationStack {
            List(model.log.reversed()) { l in
                Text(l.text).font(.system(.footnote, design: .monospaced))
                    .foregroundStyle(color(l.level))
            }
            .overlay {
                if model.log.isEmpty {
                    Text("Nothing yet").foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Activity")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Clear") { model.clearLog() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
    private func color(_ l: LogLevel) -> Color {
        switch l {
        case .info: return .primary
        case .ok: return .green
        case .warn: return .orange
        case .bad: return .red
        }
    }
}

/// One theme in the picker grid, like the Python UI chips:
/// artwork preview, name, subtitle; the selected chip gets
/// a theme-accent border. Tapping it also returns the
/// accent to the theme's own color.
struct ThemeChip: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    let palette: Palette

    private var selected: Bool { theme.themeID == palette.id }

    var body: some View {
        Button {
            withAnimation(.easeInOut(duration: 0.25)) {
                theme.selectTheme(palette.id)
            }
        } label: {
            VStack(alignment: .leading, spacing: 0) {
                Color.clear
                    .frame(height: 84)
                    .frame(maxWidth: .infinity)
                    .overlay {
                        // Decorative only. The artwork is portrait
                        // (560x995), so scaledToFill into this wide
                        // 84pt frame overflows ~98pt above and
                        // below; clipped() hides that visually but
                        // NOT for hit testing, so without this the
                        // overflowing image of the chip BELOW ate
                        // taps meant for this chip (and for the
                        // appearance selector above the grid) —
                        // taps seemed to land below the finger.
                        if let img = palette.bgImage {
                            Image(uiImage: img).resizable()
                                .scaledToFill()
                                .allowsHitTesting(false)
                        } else {
                            LinearGradient(
                                colors: [Color(UIColor(hex: palette.a1)),
                                         Color(UIColor(hex: palette.a2))],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing)
                        }
                    }
                    .clipped()
                HStack(spacing: 6) {
                    Circle()
                        .fill(Color(UIColor(hex: palette.act)))
                        .frame(width: 10, height: 10)
                    Text(palette.name)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                }
                .padding(.horizontal, 12).padding(.top, 8)
                Text(palette.subtitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .padding(.horizontal, 12)
                    .padding(.bottom, 10)
            }
            .background { GlassSurface(shape: RoundedRectangle(
                cornerRadius: 24, style: .continuous)) }
            .clipShape(RoundedRectangle(cornerRadius: 24,
                                        style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 24,
                                 style: .continuous)
                    .strokeBorder(
                        selected
                        ? Color(UIColor(hex: palette.act))
                        : Color.clear,
                        lineWidth: 2))
            .contentShape(RoundedRectangle(cornerRadius: 24,
                                           style: .continuous))
        }
        .buttonStyle(.plain)
    }
}

/// The Normal look: plain white in light mode, plain dark
/// in dark mode, no artwork, neutral accent.
struct NormalChip: View {
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme

    private var selected: Bool { theme.isNormal }

    var body: some View {
        Button {
            withAnimation(.easeInOut(duration: 0.25)) {
                theme.selectTheme("none")
            }
        } label: {
            VStack(alignment: .leading, spacing: 0) {
                ZStack {
                    scheme == .dark
                        ? Color(red: 0.10, green: 0.10, blue: 0.11)
                        : Color.white
                    Image(systemName: "circle.lefthalf.filled")
                        .font(.system(size: 30))
                        .foregroundStyle(.secondary)
                }
                .frame(height: 84)
                .frame(maxWidth: .infinity)
                .clipped()
                HStack(spacing: 6) {
                    Circle()
                        .fill(theme.accentColor(for: scheme))
                        .frame(width: 10, height: 10)
                    Text("Normal")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                }
                .padding(.horizontal, 12).padding(.top, 8)
                Text("White / dark, no theme")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .padding(.horizontal, 12)
                    .padding(.bottom, 10)
            }
            .background { GlassSurface(shape: RoundedRectangle(
                cornerRadius: 24, style: .continuous)) }
            .clipShape(RoundedRectangle(cornerRadius: 24,
                                        style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 24,
                                 style: .continuous)
                    .strokeBorder(
                        selected
                        ? theme.accentColor(for: scheme)
                        : Color.clear,
                        lineWidth: 2))
            .contentShape(RoundedRectangle(cornerRadius: 24,
                                           style: .continuous))
        }
        .buttonStyle(.plain)
    }
}

/// App icon picker: eight bundled designs. Nova is the
/// primary icon; the other seven are alternate icons
/// declared in Info.plist (CFBundleAlternateIcons) with
/// loose PNGs in the bundle. Tapping one asks iOS to
/// switch; iOS shows its own confirmation prompt.
struct AppIconCard: View {
    @EnvironmentObject var theme: ThemeManager
    @State private var current: String? = nil
    @State private var errorText: String?

    private struct Choice: Identifiable {
        let name: String
        /// Alternate icon name; nil is the primary icon.
        let alternate: String?
        var id: String { alternate ?? "primary" }
        var imageName: String { alternate ?? "AppIcon" }
    }

    private let choices: [Choice] = [
        Choice(name: "Glacier", alternate: "AppIcon-Snowflake"),
        Choice(name: "Nova", alternate: nil),
        Choice(name: "Portal", alternate: "AppIcon-Wormhole"),
        Choice(name: "Phoenix", alternate: "AppIcon-Phoenix"),
        Choice(name: "Emerald", alternate: "AppIcon-Emerald"),
        Choice(name: "Crimson", alternate: "AppIcon-Crimson"),
        Choice(name: "Saturn", alternate: "AppIcon-Saturn"),
        Choice(name: "Orbit", alternate: "AppIcon-Orbit"),
    ]

    /// Alternate names from older builds: Portal/Glacier
    /// were renamed (Wormhole/Snowflake) in v0.10.10 because
    /// iOS kept serving a cached blank icon for the old
    /// names after the artwork changed under them. An old
    /// selection maps to the same design's new name, so the
    /// grid shows it selected and tapping it re-applies the
    /// icon under the new name. Any other unknown name maps
    /// back to the primary Nova icon.
    private func normalized(_ name: String?) -> String? {
        guard let name else { return nil }
        switch name {
        case "AppIcon-Portal": return "AppIcon-Wormhole"
        case "AppIcon-Glacier": return "AppIcon-Snowflake"
        default:
            return choices.contains { $0.alternate == name }
                ? name : nil
        }
    }

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Text("App Icon")
                    .font(.system(size: 19, weight: .semibold,
                                  design: .serif))
                    .foregroundStyle(.primary)
                Text("Tap a design to use it on your Home Screen.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                LazyVGrid(
                    columns: Array(
                        repeating: GridItem(.flexible(), spacing: 10),
                        count: 4),
                    spacing: 14
                ) {
                    ForEach(choices) { choice in
                        Button {
                            select(choice)
                        } label: {
                            VStack(spacing: 6) {
                                preview(choice)
                                Text(choice.name)
                                    .font(.caption2.weight(
                                        current == choice.alternate
                                            ? .bold : .regular))
                                    .foregroundStyle(
                                        current == choice.alternate
                                            ? theme.accentColor
                                            : .secondary)
                                    .lineLimit(1)
                            }
                            .frame(maxWidth: .infinity)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
                if let errorText {
                    Text(errorText)
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }
        }
        .onAppear {
            current = normalized(
                UIApplication.shared.alternateIconName)
            theme.refreshAlternateIcon()
        }
    }

    @ViewBuilder
    private func preview(_ choice: Choice) -> some View {
        let selected = current == choice.alternate
        Group {
            if let image = UIImage(named: choice.imageName) {
                Image(uiImage: image)
                    .resizable()
                    .scaledToFill()
            } else {
                theme.accentColor.opacity(0.25)
            }
        }
        .frame(width: 62, height: 62)
        .clipShape(RoundedRectangle(cornerRadius: 14,
                                    style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(selected ? theme.accentColor
                                       : Color.primary.opacity(0.12),
                              lineWidth: selected ? 3 : 1))
        .allowsHitTesting(false)
    }

    private func select(_ choice: Choice) {
        // Also allow re-selecting Nova when iOS still holds
        // an alternate name from an older build.
        guard current != choice.alternate
            || UIApplication.shared.alternateIconName
                != choice.alternate else { return }
        guard UIApplication.shared.supportsAlternateIcons else {
            errorText = "This device does not support "
                + "changing the app icon."
            return
        }
        errorText = nil
        UIApplication.shared.setAlternateIconName(
            choice.alternate) { error in
            DispatchQueue.main.async {
                if let error {
                    errorText = "Could not change the icon: "
                        + error.localizedDescription
                    current = normalized(
                        UIApplication.shared.alternateIconName)
                    theme.refreshAlternateIcon()
                } else {
                    current = choice.alternate
                    // Header logo (Normal look) follows at once.
                    theme.alternateIconName = choice.alternate
                }
            }
        }
    }
}
