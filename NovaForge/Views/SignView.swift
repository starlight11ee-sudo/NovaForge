import SwiftUI
import UniformTypeIdentifiers

struct SignView: View {
    @EnvironmentObject var model: AppModel
    @State private var picking = false
    @State private var ipa: URL?
    @State private var opts = SignOptions()

    private var ipaType: [UTType] { [UTType(filenameExtension: "ipa") ?? .data, .zip] }

    var body: some View {
        Page(title: "Sign") {
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    Label(ipa?.lastPathComponent ?? "No IPA selected", systemImage: "shippingbox")
                        .font(.body.weight(.semibold)).lineLimit(1)
                    Button("Choose IPA…") { picking = true }.buttonStyle(GhostButtonStyle())
                }
            }
            Card {
                VStack(spacing: 10) {
                    Toggle("Boost RAM (extended entitlements)", isOn: $opts.ram)
                    Toggle("Remove app extensions", isOn: $opts.removeExtensions)
                    Toggle("Keep IPA after install", isOn: $opts.keep)
                }.font(.subheadline)
            }
            Button("Sign & Install") { if let ipa { model.sign(ipa, opts) } }
                .buttonStyle(PrimaryButtonStyle()).disabled(ipa == nil || model.busy)
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: ipaType) { result in
            guard case .success(let url) = result else { return }
            // Copy into the sandbox so access outlives the picker.
            let ok = url.startAccessingSecurityScopedResource()
            defer { if ok { url.stopAccessingSecurityScopedResource() } }
            let dest = FileManager.default.temporaryDirectory.appendingPathComponent(url.lastPathComponent)
            try? FileManager.default.removeItem(at: dest)
            do { try FileManager.default.copyItem(at: url, to: dest); ipa = dest } catch { ipa = nil }
        }
    }
}
