import SwiftUI

struct AccountView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @State private var email = ""
    @State private var password = ""
    @State private var showLog = false
    @State private var showDiag = false

    var body: some View {
        Page(title: "Account") {
            appearanceCard
            themeGrid

            PairingCard(pairing: model.pairing)
            TunnelCard(wg: model.engine.wg)
            AppleIDCard(apple: model.apple)
            if model.certificatesFull {
                Card {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Certificate limit reached").font(.headline)
                        Text("Apple will not issue another development certificate for this team (code 7460). Revoke the existing certificates to free a slot; NovaForge will create a fresh one.")
                            .font(.footnote).foregroundStyle(.secondary)
                        CertificateRevokeButton()
                    }
                }
            }
            Button("Activity log (\(model.log.count))") { showLog = true }.buttonStyle(GhostButtonStyle())
            Button("Diagnostics (crash, pairing & device log)") { showDiag = true }.buttonStyle(GhostButtonStyle())
        }
        .sheet(isPresented: $showLog) { LogView() }
        .sheet(isPresented: $showDiag) { DiagnosticsView() }
    }

    // MARK: Dark / Light / System

    private var appearanceCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Text("Appearance").font(.headline)
                HStack(spacing: 8) {
                    ForEach(AppearanceMode.allCases) { m in
                        Button { withAnimation(.easeInOut(duration: 0.3)) { theme.mode = m } } label: {
                            VStack(spacing: 6) {
                                Image(systemName: m.icon).font(.title3)
                                Text(m.title).font(.caption.weight(.semibold))
                            }
                            .frame(maxWidth: .infinity).padding(.vertical, 12)
                            .background(theme.mode == m ? theme.accent(for: scheme).opacity(0.22) : Color.clear,
                                        in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .strokeBorder(theme.mode == m ? theme.accent(for: scheme) : Color.secondary.opacity(0.25), lineWidth: 1.2))
                            .foregroundStyle(theme.mode == m ? theme.accent(for: scheme) : Color.primary)
                        }.buttonStyle(.plain)
                    }
                }
            }
        }
    }

    private var themeGrid: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Text("Look").font(.headline)
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 150), spacing: 10)], spacing: 10) {
                    ForEach(Palette.all) { p in
                        Button { withAnimation { theme.paletteID = p.id } } label: {
                            HStack(spacing: 10) {
                                Group {
                                    if let img = p.bgImage {
                                        Image(uiImage: img).resizable().scaledToFill()
                                    } else { Color.gray }
                                }
                                .frame(width: 38, height: 38)
                                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(p.name).font(.footnote.weight(.semibold))
                                    Text(p.subtitle).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(8)
                            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .strokeBorder(theme.paletteID == p.id ? theme.accent(for: scheme) : Color.secondary.opacity(0.2),
                                              lineWidth: theme.paletteID == p.id ? 2 : 1))
                        }.buttonStyle(.plain)
                    }
                }
            }
        }
    }
}

struct LogView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        NavigationStack {
            List(model.log.reversed()) { l in
                Text(l.text).font(.system(.footnote, design: .monospaced))
                    .foregroundStyle(color(l.level))
            }
            .overlay { if model.log.isEmpty { Text("Nothing yet").foregroundStyle(.secondary) } }
            .navigationTitle("Activity")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) { Button("Clear") { model.clearLog() } }
                ToolbarItem(placement: .topBarTrailing) { Button("Done") { dismiss() } }
            }
        }
    }
    private func color(_ l: LogLevel) -> Color {
        switch l { case .info: return .primary; case .ok: return .green; case .warn: return .orange; case .bad: return .red }
    }
}
