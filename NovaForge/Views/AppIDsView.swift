import SwiftUI

struct AppIDsView: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        Page(title: "App IDs") {
            Button("Load App IDs") { model.loadAppIDs() }
                .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
            Button("Prepare signing certificate") { model.prepareCertificate() }
                .buttonStyle(GhostButtonStyle()).disabled(model.busy)
            // Revoke is only offered when another tool's certificate
            // is blocking NovaForge (Apple code 7460). When the
            // certificate is NovaForge's own, it never appears.
            if model.certificatesFull {
                CertificateRevokeButton()
            }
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

/// Frees a development-certificate slot when Apple refuses a new
/// certificate (code 7460). Revoking is destructive for apps signed
/// with those certificates, so it always asks first.
struct CertificateRevokeButton: View {
    @EnvironmentObject var model: AppModel
    @State private var showConfirm = false

    var body: some View {
        Button("Revoke development certificates") { showConfirm = true }
            .buttonStyle(GhostButtonStyle()).disabled(model.busy)
            .confirmationDialog(
                "Revoke all development certificates?",
                isPresented: $showConfirm,
                titleVisibility: .visible
            ) {
                Button("Revoke and create a new certificate",
                       role: .destructive) {
                    model.revokeCertificates()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Apps signed with the current certificates will stop working until they are re-signed. NovaForge will create a fresh certificate right after revoking.")
            }
    }
}
