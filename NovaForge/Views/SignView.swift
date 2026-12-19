import SwiftUI
import UniformTypeIdentifiers

struct SignView: View {
    @EnvironmentObject var model: AppModel
    @State private var picking = false
    @State private var ipa: URL?
    @State private var ipaName: String?
    @State private var ipaIcon: Data?
    @State private var opts = SignOptions()

    private var ipaType: [UTType] { [UTType(filenameExtension: "ipa") ?? .data, .zip] }

    var body: some View {
        Page(title: "Sign") {
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 12) {
                        AppIconView(name: ipaName
                                        ?? ipa?.lastPathComponent
                                        ?? "IPA",
                                    iconData: ipaIcon, size: 52)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(ipaName ?? ipa?.lastPathComponent
                                 ?? "No IPA selected")
                                .font(.body.weight(.semibold))
                                .lineLimit(1)
                            if ipa != nil {
                                Text(ipa?.lastPathComponent ?? "")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                        Spacer()
                    }
                    Button("Choose IPA…") { picking = true }
                        .buttonStyle(GhostButtonStyle())
                }
            }
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    Toggle("Remove app extensions",
                           isOn: $opts.removeExtensions)
                    Text("Boost RAM (extended entitlements) is always on. The signed IPA is deleted after installing.")
                        .font(.caption).foregroundStyle(.secondary)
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
            do {
                try FileManager.default.copyItem(at: url, to: dest)
                ipa = dest
                ipaName = nil
                ipaIcon = nil
                loadIcon(from: dest)
            } catch { ipa = nil }
        }
    }

    /// Reads the IPA's name and icon off the main thread.
    private func loadIcon(from url: URL) {
        DispatchQueue.global(qos: .utility).async {
            let info = try? IPAInspector.inspect(url: url)
            let icon = IPAInspector.iconData(url: url)
            DispatchQueue.main.async {
                guard ipa == url else { return }
                ipaName = info?.displayName
                ipaIcon = icon
            }
        }
    }
}
