import SwiftUI

struct AppIDsView: View {
    @EnvironmentObject var model: AppModel

    private var emptyText: String {
        if !model.signedIn {
            return "Sign in first (Account tab, step 2), then load "
                + "your App IDs. The signing certificate is prepared "
                + "automatically when you sign."
        }
        if model.busy {
            return "Loading your App IDs…"
        }
        if model.appIDsLoaded {
            return "No App IDs on this team yet. Sign an app and "
                + "NovaForge creates one for it."
        }
        return "Tap Load App IDs to see this team's App IDs. The "
            + "signing certificate is prepared automatically when "
            + "you sign."
    }

    var body: some View {
        Page(title: "App IDs") {
            Button("Load App IDs") { model.loadAppIDs() }
                .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
            if model.appIDs.isEmpty {
                Card { Text(emptyText).font(.footnote).foregroundStyle(.secondary) }
            } else {
                Card(padding: 4) {
                    VStack(spacing: 0) {
                        ForEach(model.appIDs) { id in
                            HStack(spacing: 12) {
                                AppIconView(name: id.name, iconData: id.iconData, size: 40)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(id.name).font(.body.weight(.semibold))
                                    Text(id.bundleID).font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                DaysLeftBadge(days: id.daysLeft)
                            }.padding(12)
                            if id != model.appIDs.last { Divider().opacity(0.4) }
                        }
                    }
                }
            }
        }
        .onAppear { model.loadAppIDsIfNeeded() }
        .onChange(of: model.apple.phase) { _, _ in
            model.loadAppIDsIfNeeded()
        }
    }
}
