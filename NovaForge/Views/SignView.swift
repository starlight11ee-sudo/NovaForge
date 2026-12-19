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

/// iOS Contacts-style swipe-to-delete row, contained in its
/// card: everything is clipped to the rounded card bounds, so
/// the row never slides past the screen edge and the red
/// delete button is never half-clipped. Dragging left slides
/// the content inside the card and reveals a round red trash
/// button with a margin; a full swipe expands it into a red
/// pill (still inside the card) and deletes on release. Tap
/// selects, or closes the row when it is open. Only
/// horizontally-dominant drags move the row, so vertical
/// page scrolling still works.
///
/// Geometry at 390pt screen / 16pt page padding: card width
/// 358. Open offset -84 reveals 84pt; the 52pt circle sits
/// with 16pt trailing margin (spans 290...342), fully inside.
/// Full swipe clamps at -(358-16); the pill then spans
/// 32...342, still inside the card.
struct SwipeDeleteRow<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    let onTap: () -> Void
    let onDelete: () -> Void
    @ViewBuilder var content: () -> Content

    @State private var offset: CGFloat = 0
    @State private var dragStart: CGFloat = 0
    @State private var axisLocked: Bool? = nil  // true = horizontal
    @State private var deleting = false

    private let openWidth: CGFloat = 84
    private let deleteThreshold: CGFloat = 170
    private let buttonSize: CGFloat = 52
    private let buttonMargin: CGFloat = 16
    private let corner: CGFloat = 22

    /// Red shape width: a circle while the row is merely
    /// open, growing leftwards into a pill on a full swipe.
    /// Its right edge never moves (buttonMargin from the
    /// card's right edge), so it cannot clip off-screen.
    private func pillWidth(cardWidth: CGFloat) -> CGFloat {
        let reveal = -offset
        guard reveal > openWidth else { return buttonSize }
        return min(cardWidth - 2 * buttonMargin,
                   buttonSize + (reveal - openWidth))
    }

    var body: some View {
        GeometryReader { geo in
            ZStack(alignment: .trailing) {
                // Card interior behind the sliding content.
                RoundedRectangle(cornerRadius: corner,
                                 style: .continuous)
                    .fill(.ultraThinMaterial)
                    .overlay(
                        RoundedRectangle(cornerRadius: corner,
                                         style: .continuous)
                            .fill(scheme == .dark
                                  ? Color.black.opacity(0.38)
                                  : Color.white.opacity(0.55)))

                // Round red trash button / expanding pill,
                // always fully inside the card.
                if offset < -4 {
                    Capsule()
                        .fill(Color(red: 1.0, green: 0.23,
                                    blue: 0.19))
                        .frame(width: pillWidth(
                                   cardWidth: geo.size.width),
                               height: buttonSize)
                        .overlay(alignment: .trailing) {
                            Button {
                                deleteRow(width: geo.size.width)
                            } label: {
                                Image(systemName: "trash")
                                    .font(.system(size: 19,
                                                  weight: .semibold))
                                    .foregroundStyle(.white)
                                    .frame(width: buttonSize,
                                           height: buttonSize)
                                    .contentShape(Circle())
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.trailing, buttonMargin)
                }

                content()
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .frame(width: geo.size.width, height: 64,
                           alignment: .leading)
                    .background {
                        RoundedRectangle(cornerRadius: corner,
                                         style: .continuous)
                            .fill(.ultraThinMaterial)
                            .overlay(
                                RoundedRectangle(
                                    cornerRadius: corner,
                                    style: .continuous)
                                    .fill(scheme == .dark
                                          ? Color.black
                                              .opacity(0.38)
                                          : Color.white
                                              .opacity(0.55)))
                    }
                    .offset(x: offset)
                    .contentShape(Rectangle())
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
                                // Never past the card's left
                                // edge minus a small sliver.
                                offset = min(0, max(
                                    -(geo.size.width
                                      - buttonMargin),
                                    proposed))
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
            // The card bounds are the hard limit: sliding
            // content and the delete pill are clipped here,
            // never reaching the screen edges.
            .clipShape(RoundedRectangle(cornerRadius: corner,
                                        style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: corner,
                                 style: .continuous)
                    .strokeBorder(
                        scheme == .dark
                        ? Color.white.opacity(0.20)
                        : Color.black.opacity(0.08),
                        lineWidth: 1))
        }
        .frame(height: 64)
    }

    private func deleteRow(width: CGFloat) {
        guard !deleting else { return }
        deleting = true
        withAnimation(.easeIn(duration: 0.22)) {
            offset = -width
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.24) {
            onDelete()
        }
    }
}
