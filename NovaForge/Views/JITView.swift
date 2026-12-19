import SwiftUI

struct JITView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Page(title: "JIT") {
            Card {
                Label("JIT is not ported yet. Scanning works; Enable will say so plainly and change nothing.",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote).foregroundStyle(.orange)
            }
            Button("Scan apps") { model.scanApps() }
                .buttonStyle(GhostButtonStyle()).disabled(model.busy)
            if model.apps.isEmpty {
                Card { Text("Scan to see apps that can run with JIT.").font(.footnote).foregroundStyle(.secondary) }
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
