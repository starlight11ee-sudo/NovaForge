import SwiftUI

struct PairingCard: View {
    @ObservedObject var pairing: PairingService
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @State private var showLog = false

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("Pair iPhone").font(.headline)
                    Spacer()
                    if case .paired = pairing.phase { Image(systemName: "checkmark.seal.fill").foregroundStyle(.green) }
                }
                ForEach(Diagnostics.buildProblems, id: \.self) { p in
                    Label(p, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.orange)
                }
                PiPPreview().aspectRatio(16.0 / 9.0, contentMode: .fit)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                content
                if !pairing.logLines.isEmpty {
                    DisclosureGroup("Pairing log", isExpanded: $showLog) {
                        Text(pairing.logLines.suffix(30).joined(separator: "\n"))
                            .font(.system(.caption2, design: .monospaced))
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }.font(.footnote)
                }
            }
        }
    }

    @ViewBuilder private var content: some View {
        switch pairing.phase {
        case .idle:
            Text("Needs Wi-Fi and Developer Mode on. After you tap Start, a small floating window (Picture in Picture) shows the steps and the code over Settings.")
                .font(.footnote).foregroundStyle(.secondary)
            Button("Start pairing") { pairing.start() }.buttonStyle(PrimaryButtonStyle())

        case .waiting:
            steps
            if let left = pairing.wrongLeft {
                Text("Wrong code. \(left) \(left == 1 ? "try" : "tries") left.").font(.footnote).foregroundStyle(.orange)
            }
            ProgressView().frame(maxWidth: .infinity)
            Button("Cancel") { pairing.cancel() }.buttonStyle(GhostButtonStyle())

        case .connected:
            Label("Settings connected…", systemImage: "link").font(.footnote)
            ProgressView().frame(maxWidth: .infinity)
            Button("Cancel") { pairing.cancel() }.buttonStyle(GhostButtonStyle())

        case .code(let code, let attempt):
            Text("Type this code on the iPhone").font(.footnote).foregroundStyle(.secondary)
            Text(code)
                .font(.system(size: 44, weight: .bold, design: .monospaced))
                .tracking(6)
                .foregroundStyle(theme.accent(for: scheme))
                .frame(maxWidth: .infinity)
                .textSelection(.enabled)
            Text("Try \(attempt) of \(PairingService.maxTries) · also sent as a notification")
                .font(.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity)
            Button("Cancel") { pairing.cancel() }.buttonStyle(GhostButtonStyle())

        case .paired(let name):
            Text("Paired with \(name).").font(.footnote).foregroundStyle(.secondary)
            if let url = pairing.pairingFile {
                ShareLink(item: url) { Label("Share pairing.plist", systemImage: "square.and.arrow.up") }
                    .buttonStyle(GhostButtonStyle())
            }
            Button("Pair again") { pairing.start() }.buttonStyle(GhostButtonStyle())

        case .failed(let message):
            Text(message).font(.footnote).foregroundStyle(.red)
            if message == PairingService.localNetworkHelp {
                Button("Open Settings") {
                    if let u = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(u) }
                }.buttonStyle(GhostButtonStyle())
            }
            Button("Try again") { pairing.start() }.buttonStyle(PrimaryButtonStyle())
        }
    }

    private var steps: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("On this iPhone, open:").font(.footnote).foregroundStyle(.secondary)
            Text("Settings › Privacy & Security › Developer Mode › Pair with NovaForge").font(.footnote.weight(.semibold))
            Text("Allow Local Network and Notifications when asked. Keep the Developer Mode page open.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}
