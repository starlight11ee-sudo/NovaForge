import SwiftUI

/// Account step 3: Phone link (Python UI layout). The tunnel
/// server starts by itself when connecting; there is no manual
/// start/stop button. The WireGuard tunnel is turned on in the
/// WireGuard app (import the config below once).
struct TunnelCard: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @ObservedObject var wg: WGLoop
    @State private var showConfig = false
    @State private var configFile: URL?

    /// WireGuard imports tunnels from .conf files, not shared text,
    /// so the config is written out as NovaForge.conf for sharing.
    private func prepareConfigFile() {
        let url = NovaForgePaths.exports
            .appendingPathComponent("NovaForge.conf")
        do {
            try Data(WGLoop.clientConfig.utf8).write(to: url)
            configFile = url
        } catch {
            configFile = nil
        }
    }

    private var statusText: String {
        if model.deviceConnected {
            return "Connected to the phone. You can turn Mobile Data ON now."
        }
        if model.tunnelConnected {
            return "Tunnel is on. Tap Connect to phone."
        }
        return "Turn Mobile Data OFF, keep Wi-Fi on, turn the tunnel on in the WireGuard app, then tap Connect to phone."
    }

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                StepHeader(title: "Phone link",
                           pill: model.deviceConnected ? "Linked" : "Pending",
                           done: model.deviceConnected)
                Text(statusText)
                    .font(.footnote).foregroundStyle(.white.opacity(0.75))
                if let error = wg.lastError {
                    Text(error).font(.footnote).foregroundStyle(.red)
                }
                Button("Connect to phone") { model.connectPhone() }
                    .buttonStyle(GhostButtonStyle())
                    .disabled(model.busy)
                DisclosureGroup("WireGuard config (import once)",
                                isExpanded: $showConfig) {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Adds the loopback tunnel to the WireGuard app in one step. Pick WireGuard in the share sheet, then turn the tunnel on.")
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.65))
                        Text(WGLoop.clientConfig)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.85))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        if let configFile {
                            ShareLink(item: configFile) {
                                Label("Share NovaForge.conf",
                                      systemImage: "square.and.arrow.up")
                            }
                            .buttonStyle(GhostButtonStyle())
                        }
                    }
                    .padding(.top, 8)
                }
                .font(.footnote)
                .foregroundStyle(.white.opacity(0.85))
            }
        }
        .onAppear {
            model.refreshTunnelStatus()
            prepareConfigFile()
        }
        .onChange(of: scenePhase) { _, phase in
            // Returning from the WireGuard app does not re-fire
            // onAppear, so refresh the tunnel status here.
            if phase == .active { model.refreshTunnelStatus() }
        }
    }
}
