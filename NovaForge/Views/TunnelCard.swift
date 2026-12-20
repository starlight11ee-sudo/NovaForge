import SwiftUI

/// Account step 3: Phone link (Python UI layout). The tunnel
/// server starts at app launch and the link connects by itself
/// once the tunnel is on; the Connect button stays as a manual
/// option. The WireGuard tunnel is turned on in the WireGuard
/// app (import the config below once).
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
            return "Connected to the phone. You can turn Mobile Data ON now — the link stays up, then Refresh or Sign as usual."
        }
        if wg.portHeldByOtherApp {
            return "Another app is holding the tunnel port, so NovaForge cannot listen for the WireGuard handshake. Close that app, then turn the tunnel on again."
        }
        if model.tunnelConnected && wg.handshakes == 0 {
            // Interface/route exists but no handshake reached
            // this server yet: packets black-hole until it does.
            return "Tunnel is on, but the handshake has not reached NovaForge yet. Keep NovaForge open a few seconds; if it stays like this, turn the tunnel off and on again in your VPN app. On mobile data use a loopback VPN app — WireGuard only links on Wi-Fi."
        }
        if model.autoLinking {
            return "Tunnel is on. Linking to the phone automatically…"
        }
        if model.tunnelConnected {
            return "Tunnel is on. NovaForge will link by itself, or tap Connect to phone."
        }
        return "Not linked yet. Follow the mobile-data steps below — the same flow as the Python app."
    }

    /// The proven mobile-data flow (Python): link first with
    /// Mobile Data off, then turn it back on for the internet
    /// side of Refresh/Sign. First-time pairing is step 1
    /// and needs Wi-Fi; this link flow is for after pairing.
    private var mobileDataSteps: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Refresh on mobile data:")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.primary)
            Text("1. Keep NovaForge open (its tunnel server "
                + "must be listening).\n"
                + "2. Turn Mobile Data OFF in Control Center, "
                + "keep the Wi-Fi switch ON.\n"
                + "3. Turn the tunnel on in a loopback VPN "
                + "app, then come back here.\n"
                + "4. Wait for Linked above, then turn Mobile "
                + "Data back ON — the link stays up.\n"
                + "5. Now Refresh or Sign.")
                .font(.footnote)
                .foregroundStyle(Color.primary.opacity(0.75))
            Text("On mobile data, use a loopback VPN app: "
                + "WireGuard only links on Wi-Fi. First-time "
                + "pairing (step 1) needs a Wi-Fi network. "
                + "After pairing, you do not need to join "
                + "one — only the Wi-Fi switch stays on.")
                .font(.caption)
                .foregroundStyle(Color.primary.opacity(0.65))
        }
    }

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                StepHeader(title: "Phone link",
                           pill: model.deviceConnected ? "Linked" : "Offline",
                           done: model.deviceConnected)
                Text(statusText)
                    .font(.footnote).foregroundStyle(Color.primary.opacity(0.75))
                if !model.deviceConnected {
                    mobileDataSteps
                }
                if let error = wg.lastError {
                    Text(error).font(.footnote).foregroundStyle(.red)
                }
                Button("Connect to phone") { model.connectPhone() }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(model.busy)
                DisclosureGroup("WireGuard config (import once)",
                                isExpanded: $showConfig) {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Adds the loopback tunnel to the WireGuard app in one step. Pick WireGuard in the share sheet, then turn the tunnel on. WireGuard links on Wi-Fi; on mobile data, use a loopback VPN app instead.")
                            .font(.caption)
                            .foregroundStyle(Color.primary.opacity(0.65))
                        Text(WGLoop.clientConfig)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(Color.primary.opacity(0.85))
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
                .foregroundStyle(Color.primary.opacity(0.85))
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
