import SwiftUI

/// JIT like StikDebug / the Python UI: scan lists every
/// pairing-installed (development-signed) app, emulator and
/// normal alike, each row showing its script
/// (Universal / Legacy / Detach),
/// tap a row to select it, then Enable. The script can be
/// overridden with the Auto / Detach / Universal / Legacy
/// selector, exactly like the Python JIT tab. Selection and
/// script choice are remembered.
struct JITView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @AppStorage("jit.selectedIdent") private var selectedIdent = ""
    @AppStorage("jit.script") private var scriptChoice = "auto"

    /// Every pairing-installed app, emulator and normal
    /// alike; known emulator / JIT apps first.
    private var jitApps: [InstalledApp] {
        model.apps.sorted {
            let a = JIT.isKnownJITApp(name: $0.name,
                                      bundleID: $0.ident)
            let b = JIT.isKnownJITApp(name: $1.name,
                                      bundleID: $1.ident)
            if a != b { return a }
            return $0.name.localizedCaseInsensitiveCompare(
                $1.name) == .orderedAscending
        }
    }

    private var selected: InstalledApp? {
        jitApps.first { $0.ident == selectedIdent } ?? jitApps.first
    }

    private var overrideScript: JITScript? {
        switch scriptChoice {
        case "detach": return .detach
        case "universal": return .universal
        case "legacy": return .legacy
        default: return nil
        }
    }

    private var emptyText: String {
        if model.pairing.record == nil {
            return "Pair your iPhone first (Account tab, step 1), "
                + "then scan."
        }
        if model.busy {
            return "Scanning…"
        }
        if model.apps.isEmpty {
            return "Tap Scan apps."
        }
        return "No pairing-installed app found. Sign one with "
            + "NovaForge first, then scan again."
    }

    var body: some View {
        Page(title: "JIT") {
            Card {
                Text("Enable starts the app with JIT through the "
                     + "NovaForge tunnel, like StikDebug. The "
                     + "developer disk image is downloaded and "
                     + "installed once, the first time. Keep "
                     + "NovaForge running in the background while "
                     + "an emulator starts.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Button("Scan apps") { model.scanApps() }
                .buttonStyle(GhostButtonStyle()).disabled(model.busy)
            if jitApps.isEmpty {
                Card {
                    Text(emptyText)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } else {
                GlassSegmented(
                    options: [("Auto", "auto"), ("Detach", "detach"),
                              ("Universal", "universal"),
                              ("Legacy", "legacy")],
                    selection: $scriptChoice)
                ForEach(jitApps) { app in
                    row(app)
                }
                if let selected {
                    Button("Enable JIT for \(selected.name)") {
                        model.jit(selected, script: overrideScript)
                    }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(model.busy)
                }
            }
        }
    }

    private func row(_ app: InstalledApp) -> some View {
        let isSelected = selected?.ident == app.ident
        let script = overrideScript
            ?? JIT.scriptFor(name: app.name, bundleID: app.ident)
        return Card {
            HStack(spacing: 12) {
                AppIconView(name: app.name,
                            iconData: app.iconData,
                            size: 44)
                VStack(alignment: .leading, spacing: 3) {
                    Text(app.name).font(.body.weight(.semibold))
                    Text(JIT.baseBundleID(app.ident))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    scriptPill(script)
                }
                Spacer()
                if isSelected {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.title2)
                        .foregroundStyle(
                            theme.accentColor(for: scheme))
                } else {
                    Image(systemName: "circle")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                }
            }
            .contentShape(Rectangle())
            .onTapGesture { selectedIdent = app.ident }
        }
        .overlay(
            RoundedRectangle(cornerRadius: 30, style: .continuous)
                .strokeBorder(
                    theme.accentColor(for: scheme)
                        .opacity(isSelected ? 0.85 : 0),
                    lineWidth: 2)
                .allowsHitTesting(false))
    }

    private func scriptPill(_ script: JITScript) -> some View {
        let color = theme.accentColor(for: scheme)
        return Text(script.label)
            .font(.caption.weight(.bold))
            .foregroundStyle(color)
            .padding(.horizontal, 10).padding(.vertical, 3)
            .background(color.opacity(
                scheme == .dark ? 0.18 : 0.14), in: Capsule())
            .overlay(Capsule().strokeBorder(
                color.opacity(0.45), lineWidth: 1))
    }
}
