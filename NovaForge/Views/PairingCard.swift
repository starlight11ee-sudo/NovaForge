import SwiftUI

/// Account step 1: Pair this iPhone (Python UI layout).
struct PairingCard: View {
    @ObservedObject var pairing: PairingService
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @State private var showLog = false

    private var isRunning: Bool {
        switch pairing.phase {
        case .waiting, .connected, .code: return true
        case .idle, .paired, .failed: return false
        }
    }

    private var pill: (text: String, done: Bool) {
        switch pairing.phase {
        case .paired: return ("Done", true)
        case .waiting, .connected, .code: return ("Working", false)
        case .idle, .failed: return ("Pending", false)
        }
    }

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                StepHeader(title: "Pair this iPhone",
                           pill: pill.text, done: pill.done)
                ForEach(Diagnostics.buildProblems, id: \.self) { p in
                    Label(p, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption).foregroundStyle(.orange)
                }
                // The floating code window source is only on screen
                // while pairing actually runs.
                if isRunning {
                    PiPPreview().aspectRatio(16.0 / 9.0, contentMode: .fit)
                        .clipShape(RoundedRectangle(cornerRadius: 16,
                                                    style: .continuous))
                }
                content
                if !pairing.logLines.isEmpty {
                    DisclosureGroup("Pairing log", isExpanded: $showLog) {
                        Text(pairing.logLines.suffix(30)
                                .joined(separator: "\n"))
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(Color.primary.opacity(0.8))
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .font(.footnote)
                    .foregroundStyle(Color.primary.opacity(0.85))
                }
            }
        }
    }

    @ViewBuilder private var content: some View {
        switch pairing.phase {
        case .idle:
            Text("Developer Mode › Pair with NovaForge")
                .font(.footnote).foregroundStyle(Color.primary.opacity(0.75))
            Text("First-time pairing needs Wi-Fi and Developer Mode on. After pairing, Refresh can work on mobile data with the Phone link steps below. After you tap Start, a small floating window (Picture in Picture) shows the steps and the code over Settings.")
                .font(.footnote).foregroundStyle(Color.primary.opacity(0.65))
            Button("Start (PiP)") { pairing.start() }
                .buttonStyle(PrimaryButtonStyle())

        case .waiting:
            steps
            if let left = pairing.wrongLeft {
                Text("Wrong code. \(left) \(left == 1 ? "try" : "tries") left.")
                    .font(.footnote).foregroundStyle(.orange)
            }
            ProgressView().tint(theme.accent(for: scheme))
                .frame(maxWidth: .infinity)
            Button("Stop") { pairing.cancel() }
                .buttonStyle(GhostButtonStyle())

        case .connected:
            Label("Settings connected…", systemImage: "link")
                .font(.footnote).foregroundStyle(.primary)
            ProgressView().tint(theme.accent(for: scheme))
                .frame(maxWidth: .infinity)
            Button("Stop") { pairing.cancel() }
                .buttonStyle(GhostButtonStyle())

        case .code(let code, let attempt):
            Text("Type this code on the iPhone")
                .font(.footnote).foregroundStyle(Color.primary.opacity(0.75))
            Text(code)
                .font(.system(size: 44, weight: .bold, design: .monospaced))
                .tracking(6)
                .foregroundStyle(theme.accent(for: scheme))
                .frame(maxWidth: .infinity)
                .textSelection(.enabled)
            Text("Try \(attempt) of \(PairingService.maxTries) · also sent as a notification")
                .font(.caption).foregroundStyle(Color.primary.opacity(0.65))
                .frame(maxWidth: .infinity)
            Button("Stop") { pairing.cancel() }
                .buttonStyle(GhostButtonStyle())

        case .paired(let name):
            HStack(spacing: 10) {
                Text("Paired: \(name)")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(theme.accent(for: scheme))
                Spacer()
                Button("Re-pair") { pairing.start() }
                    .buttonStyle(SmallPillButtonStyle())
            }
            if let url = pairing.pairingFile {
                ShareLink(item: url) {
                    Label("Share pairing.plist",
                          systemImage: "square.and.arrow.up")
                }
                .buttonStyle(GhostButtonStyle())
            }

        case .failed(let message):
            Text(message).font(.footnote).foregroundStyle(.red)
            if message == PairingService.localNetworkHelp {
                Button("Open Settings") {
                    if let u = URL(string: UIApplication.openSettingsURLString) {
                        UIApplication.shared.open(u)
                    }
                }
                .buttonStyle(GhostButtonStyle())
            }
            Button("Try again") { pairing.start() }
                .buttonStyle(PrimaryButtonStyle())
        }
    }

    private var steps: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("On this iPhone, open:")
                .font(.footnote).foregroundStyle(Color.primary.opacity(0.75))
            Text("Settings › Privacy & Security › Developer Mode › Pair with NovaForge")
                .font(.footnote.weight(.semibold)).foregroundStyle(.primary)
            Text("Allow Local Network and Notifications when asked. Keep the Developer Mode page open.")
                .font(.caption).foregroundStyle(Color.primary.opacity(0.65))
        }
    }
}
