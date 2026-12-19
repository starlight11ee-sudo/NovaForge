import SwiftUI

/// NovaForge tunnel + device link status. The tunnel itself is the
/// WireGuard loopback: start the server here, turn the tunnel on in
/// the WireGuard app (import the config below once), then Connect.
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

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("NovaForge tunnel").font(.headline)
                    Spacer()
                    if model.tunnelConnected {
                        Image(systemName: "checkmark.seal.fill")
                            .foregroundStyle(.green)
                    }
                }
                Text(model.tunnelConnected
                     ? "Tunnel connected."
                     : "Tunnel not connected. Start the server, then turn the tunnel on in the WireGuard app.")
                    .font(.footnote).foregroundStyle(.secondary)
                if let error = wg.lastError {
                    Text(error).font(.footnote).foregroundStyle(.red)
                }
                if wg.isRunning {
                    Text("Server running · \(wg.packets) packet(s)")
                        .font(.caption).foregroundStyle(.secondary)
                    Button("Stop tunnel server") { wg.stop(); model.refreshTunnelStatus() }
                        .buttonStyle(GhostButtonStyle())
                } else {
                    Button("Start tunnel server") { _ = wg.start(); model.refreshTunnelStatus() }
                        .buttonStyle(PrimaryButtonStyle())
                }
                Button(model.deviceConnected ? "Connected to Phone" : "Connect to Phone") {
                    model.connectPhone()
                }
                .buttonStyle(GhostButtonStyle()).disabled(model.busy)
                DisclosureGroup("WireGuard config (import once)", isExpanded: $showConfig) {
                    Text(WGLoop.clientConfig)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if let configFile {
                        ShareLink(item: configFile) {
                            Label("Share NovaForge.conf", systemImage: "square.and.arrow.up")
                        }.buttonStyle(GhostButtonStyle())
                    }
                }.font(.footnote)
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
