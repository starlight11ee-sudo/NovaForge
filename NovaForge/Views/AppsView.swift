import SwiftUI

struct AppsView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Page(title: "Apps") {
            Button("Scan installed apps") { model.scanApps() }
                .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
            Button("Refresh all profiles") { model.refreshAll() }
                .buttonStyle(GhostButtonStyle()).disabled(model.busy)

            if model.apps.isEmpty {
                Card { Text("No apps yet. Pair your iPhone, then scan. Only apps installed through pairing are shown.").font(.footnote).foregroundStyle(.secondary) }
            } else {
                Card(padding: 4) {
                    VStack(spacing: 0) {
                        ForEach(model.apps) { app in
                            HStack(spacing: 12) {
                                AppIconView(name: app.name,
                                            iconData: app.iconData)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(app.name).font(.body.weight(.semibold))
                                    Text(app.ident).font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                DaysLeftBadge(days: app.daysLeft)
                                Button { model.refresh(app) } label: { Image(systemName: "arrow.clockwise") }
                                    .disabled(model.busy)
                            }
                            .padding(12)
                            if app != model.apps.last { Divider().opacity(0.4) }
                        }
                    }
                }
                Text("Refresh renews the App ID and installs a fresh profile. App data is kept.")
                    .font(.caption).foregroundStyle(.secondary)
                    .padding(.horizontal, 4)
            }
        }
    }
}
