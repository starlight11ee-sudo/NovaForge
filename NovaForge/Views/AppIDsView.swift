import SwiftUI

struct AppIDsView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Page(title: "App IDs") {
            Button("Load App IDs") { model.loadAppIDs() }
                .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
            Button("Prepare signing certificate") { model.prepareCertificate() }
                .buttonStyle(GhostButtonStyle()).disabled(model.busy)
            if model.appIDs.isEmpty {
                Card { Text("Sign in first, then load your App IDs.").font(.footnote).foregroundStyle(.secondary) }
            } else {
                Card(padding: 4) {
                    VStack(spacing: 0) {
                        ForEach(model.appIDs) { id in
                            HStack {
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
    }
}

