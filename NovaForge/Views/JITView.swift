import SwiftUI

/// JIT like the Python UI: scan the development-signed apps, tap
/// Enable, and NovaForge installs the developer disk image once
/// (when the device offers cryptexd), launches the app and
/// attaches debugserver. Emulators that ask for JIT through brk
/// are served until they detach.
struct JITView: View {
    @EnvironmentObject var model: AppModel

    private var emptyText: String {
        if model.pairing.record == nil {
            return "Pair your iPhone first (Account tab, step 1), "
                + "then scan."
        }
        if model.busy {
            return "Scanning…"
        }
        return "Scan to see apps that can run with JIT. Only apps "
            + "installed through pairing are shown."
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
            if model.apps.isEmpty {
                Card { Text(emptyText).font(.footnote).foregroundStyle(.secondary) }
            } else {
                ForEach(model.apps) { app in
                    Card {
                        HStack(spacing: 12) {
                            AppIconView(name: app.name,
                                        iconData: app.iconData,
                                        size: 40)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(app.name).font(.body.weight(.semibold))
                                Text(app.ident).font(.caption).foregroundStyle(.secondary)
                                Text(JIT.scriptFor(name: app.name,
                                                   bundleID: app.ident).label)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Enable") { model.jit(app) }
                                .buttonStyle(PrimaryButtonStyle()).fixedSize().disabled(model.busy)
                        }
                    }
                }
            }
        }
    }
}
