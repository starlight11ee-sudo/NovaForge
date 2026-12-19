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
                VStack(spacing: 8) {
                    ForEach(library.items) { item in
                        SwipeDeleteRow(
                            onTap: { selected = item },
                            onDelete: {
                                if selected?.id == item.id {
                                    selected = nil
                                }
                                library.delete(item)
                            }
                        ) {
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
                                        .foregroundStyle(
                                            ThemeManager.mint)
                                }
                            }
                        }
                    }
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

/// iOS-style swipe-to-delete row: dragging left slides the row
/// and reveals a round red trash button; a full swipe expands
/// it into a red pill and deletes on release. Tap selects, or
/// closes the row when it is open. Only horizontally-dominant
/// drags move the row, so vertical page scrolling still works.
struct SwipeDeleteRow<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    let onTap: () -> Void
    let onDelete: () -> Void
    @ViewBuilder var content: () -> Content

    @State private var offset: CGFloat = 0
    @State private var dragStart: CGFloat = 0
    @State private var axisLocked: Bool? = nil  // true = horizontal
    @State private var deleting = false

    private let openWidth: CGFloat = 76
    private let deleteThreshold: CGFloat = 170

    var body: some View {
        GeometryReader { geo in
            ZStack(alignment: .trailing) {
                // Red circle that grows into a pill on full swipe.
                if offset < -4 {
                    Capsule()
                        .fill(Color(red: 1.0, green: 0.23,
                                    blue: 0.19))
                        .frame(width: max(52, min(geo.size.width,
                                                  -offset)),
                               height: 52)
                        .overlay(alignment: .trailing) {
                            Button { deleteRow(width: geo.size.width) }
                                label: {
                                    Image(systemName: "trash")
                                        .font(.system(size: 19,
                                                      weight: .semibold))
                                        .foregroundStyle(.white)
                                        .frame(width: 52, height: 52)
                                        .contentShape(Circle())
                                }
                                .buttonStyle(.plain)
                        }
                        .padding(.trailing, 6)
                }
                content()
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .frame(maxWidth: .infinity,
                           alignment: .leading)
                    .background {
                        RoundedRectangle(cornerRadius: 22,
                                         style: .continuous)
                            .fill(.ultraThinMaterial)
                            .overlay(
                                RoundedRectangle(
                                    cornerRadius: 22,
                                    style: .continuous)
                                    .fill(scheme == .dark
                                          ? Color.black
                                              .opacity(0.38)
                                          : Color.white
                                              .opacity(0.55)))
                    }
                    .overlay(
                        RoundedRectangle(cornerRadius: 22,
                                         style: .continuous)
                            .strokeBorder(
                                scheme == .dark
                                ? Color.white.opacity(0.20)
                                : Color.black.opacity(0.08),
                                lineWidth: 1))
                    .offset(x: offset)
                    .contentShape(RoundedRectangle(
                        cornerRadius: 22, style: .continuous))
                    .onTapGesture {
                        if offset < -4 {
                            withAnimation(.spring(
                                response: 0.32,
                                dampingFraction: 0.85)) {
                                offset = 0
                            }
                        } else {
                            onTap()
                        }
                    }
                    .simultaneousGesture(
                        DragGesture(minimumDistance: 14)
                            .onChanged { value in
                                if axisLocked == nil {
                                    axisLocked =
                                        abs(value.translation.width)
                                        > abs(value.translation.height)
                                            * 1.4
                                    dragStart = offset
                                }
                                guard axisLocked == true,
                                      !deleting else { return }
                                let proposed = dragStart
                                    + value.translation.width
                                offset = min(0, max(
                                    -geo.size.width, proposed))
                            }
                            .onEnded { value in
                                let wasHorizontal =
                                    axisLocked == true
                                axisLocked = nil
                                guard wasHorizontal,
                                      !deleting else { return }
                                if offset < -deleteThreshold
                                    || value.predictedEndTranslation
                                        .width < -260 {
                                    deleteRow(width: geo.size.width)
                                } else if offset < -48 {
                                    withAnimation(.spring(
                                        response: 0.32,
                                        dampingFraction: 0.85)) {
                                        offset = -openWidth
                                    }
                                } else {
                                    withAnimation(.spring(
                                        response: 0.32,
                                        dampingFraction: 0.85)) {
                                        offset = 0
                                    }
                                }
                            })
            }
        }
        .frame(height: 64)
    }

    private func deleteRow(width: CGFloat) {
        guard !deleting else { return }
        deleting = true
        withAnimation(.easeIn(duration: 0.22)) {
            offset = -width - 24
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.24) {
            onDelete()
        }
    }
}
