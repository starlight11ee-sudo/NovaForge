import SwiftUI

struct DiagnosticsView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var text = Diagnostics.report()

    var body: some View {
        NavigationStack {
            ScrollView {
                Text(text).font(.system(.caption2, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading).padding()
                    .textSelection(.enabled)
            }
            .navigationTitle("Diagnostics")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) { Button("Clear") { Diagnostics.clear(); text = Diagnostics.report() } }
                ToolbarItem(placement: .topBarTrailing) { ShareLink(item: text) }
                ToolbarItem(placement: .bottomBar) { Button("Done") { dismiss() } }
            }
        }
    }
}
