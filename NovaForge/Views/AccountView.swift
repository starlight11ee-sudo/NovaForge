import SwiftUI

/// Account page like the Python UI: numbered steps 1 Pair,
/// 2 Apple ID, 3 Phone link, then appearance (Automatic /
/// Light / Dark) and the custom color picker. No revoke button.
struct AccountView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var theme: ThemeManager
    @State private var showLog = false
    @State private var showDiag = false

    var body: some View {
        Page(title: "Account") {
            StepRow(number: 1) {
                PairingCard(pairing: model.pairing)
            }
            StepRow(number: 2) {
                AppleIDCard(apple: model.apple)
            }
            StepRow(number: 3, isLast: true) {
                TunnelCard(wg: model.engine.wg)
            }

            Card {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Appearance")
                        .font(.system(size: 19, weight: .semibold,
                                      design: .serif))
                        .foregroundStyle(.primary)
                    Picker("Appearance", selection: $theme.appearance) {
                        ForEach(AppearanceMode.allCases) { mode in
                            Label(mode.title, systemImage: mode.icon)
                                .tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                    ColorPicker("Custom color",
                                selection: $theme.accentColor,
                                supportsOpacity: false)
                        .font(.subheadline)
                        .foregroundStyle(.primary)
                    Button("Reset color") { theme.resetAccent() }
                        .buttonStyle(GhostButtonStyle())
                }
            }

            Button("Activity log (\(model.log.count))") { showLog = true }
                .buttonStyle(GhostButtonStyle())
            Button("Diagnostics (crash, pairing & device log)") {
                showDiag = true
            }
            .buttonStyle(GhostButtonStyle())
        }
        .sheet(isPresented: $showLog) { LogView() }
        .sheet(isPresented: $showDiag) { DiagnosticsView() }
    }
}

/// Numbered step with the vertical connector line, like the
/// Python UI steps column.
struct StepRow<Content: View>: View {
    @EnvironmentObject var theme: ThemeManager
    let number: Int
    var isLast: Bool = false
    @ViewBuilder var content: () -> Content

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text("\(number)")
                .font(.headline.weight(.bold))
                .foregroundStyle(theme.buttonText(for: .dark))
                .frame(width: 44, height: 44)
                .background(theme.accentColor, in: Circle())
            content()
        }
        .background(alignment: .topLeading) {
            if !isLast {
                Rectangle()
                    .fill(theme.accentColor.opacity(0.45))
                    .frame(width: 2)
                    .padding(.leading, 21)
                    .padding(.top, 44)
                    .padding(.bottom, -14)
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
            .overlay {
                if model.log.isEmpty {
                    Text("Nothing yet").foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Activity")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Clear") { model.clearLog() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
    private func color(_ l: LogLevel) -> Color {
        switch l {
        case .info: return .primary
        case .ok: return .green
        case .warn: return .orange
        case .bad: return .red
        }
    }
}
