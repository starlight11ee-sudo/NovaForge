import SwiftUI
import UniformTypeIdentifiers

struct SignView: View {
    @EnvironmentObject var model: AppModel
    @StateObject private var library = IPALibrary()
    @State private var picking = false
    @State private var selected: SavedIPA?
    @State private var opts = SignOptions()

    private var ipaType: [UTType] { [UTType(filenameExtension: "ipa") ?? .data, .zip] }

    var body: some View {
        Page(title: "Sign") {
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 12) {
                        AppIconView(name: selected?.displayName ?? "IPA",
                                    iconData: selected.flatMap {
                                        library.iconData(for: $0)
                                    },
                                    size: 52)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(selected?.displayName
                                 ?? "No IPA selected")
                                .font(.body.weight(.semibold))
                                .lineLimit(1)
                            if let selected {
                                Text(selected.fileName)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                        Spacer()
                    }
                    Button("Choose IPA…") { picking = true }
                        .buttonStyle(GhostButtonStyle())
                    Text("Loaded IPAs are saved below and stay after relaunch. Swipe left to delete one.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }

            if !library.items.isEmpty {
                Card(padding: 4) {
                    List {
                        ForEach(library.items) { item in
                            Button {
                                selected = item
                            } label: {
                                HStack(spacing: 12) {
                                    AppIconView(
                                        name: item.displayName,
                                        iconData: library
                                            .iconData(for: item),
                                        size: 44)
                                    VStack(alignment: .leading,
                                           spacing: 2) {
                                        Text(item.displayName)
                                            .font(.body
                                                .weight(.semibold))
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)
                                        Text(detail(for: item))
                                            .font(.caption)
                                            .foregroundStyle(
                                                .secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    if selected?.id == item.id {
                                        Image(systemName:
                                            "checkmark.circle.fill")
                                            .foregroundStyle(.green)
                                    }
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .listRowBackground(Color.clear)
                            .listRowSeparator(.hidden)
                            .swipeActions(edge: .trailing) {
                                Button(role: .destructive) {
                                    if selected?.id == item.id {
                                        selected = nil
                                    }
                                    library.delete(item)
                                } label: {
                                    Label("Delete",
                                          systemImage: "trash")
                                }
                            }
                        }
                    }
                    .listStyle(.plain)
                    .scrollContentBackground(.hidden)
                    .scrollDisabled(true)
                    .frame(height: CGFloat(library.items.count) * 68)
                }
            }

            Card {
                VStack(alignment: .leading, spacing: 10) {
                    Toggle("Remove app extensions",
                           isOn: $opts.removeExtensions)
                    Text("Boost RAM (extended entitlements) is always on. The signed IPA is deleted after installing; the saved IPA stays in the library.")
                        .font(.caption).foregroundStyle(.secondary)
                }.font(.subheadline)
            }
            Button("Sign & Install") {
                if let selected {
                    model.sign(library.url(for: selected), opts)
                }
            }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(selected == nil || model.busy)
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: ipaType) { result in
            guard case .success(let url) = result else { return }
            // Copy into the saved library so the IPA survives
            // relaunch and picker access ending.
            let ok = url.startAccessingSecurityScopedResource()
            Task {
                let entry = await library.add(from: url)
                if ok { url.stopAccessingSecurityScopedResource() }
                if let entry { selected = entry }
            }
        }
    }

    private func detail(for item: SavedIPA) -> String {
        let size = ByteCountFormatter.string(
            fromByteCount: item.size, countStyle: .file)
        let date = item.dateAdded.formatted(
            date: .abbreviated, time: .omitted)
        return "\(size) · \(date)"
    }
}
