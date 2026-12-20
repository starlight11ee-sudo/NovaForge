import SwiftUI
import UniformTypeIdentifiers

struct SignView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var theme: ThemeManager
    @Environment(\.colorScheme) private var scheme
    @StateObject private var library = IPALibrary()
    @State private var picking = false
    @State private var selected: SavedIPA?
    @State private var opts = SignOptions()
    @State private var reuseOn = false
    @State private var choosingID = false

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
                                            theme.accent(for: scheme))
                                }
                            }
                        }
                    }
                }
            }

            Card {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("More RAM").font(.subheadline.weight(.semibold))
                        GlassSegmented(
                            options: RamMode.allCases.map {
                                (label: $0.label, value: $0)
                            },
                            selection: $opts.ramMode)
                        Text("Auto turns it on only when the app asks for it.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Extensions").font(.subheadline.weight(.semibold))
                        GlassSegmented(
                            options: [(label: "Remove", value: true),
                                      (label: "Keep and register",
                                       value: false)],
                            selection: $opts.removeExtensions)
                        Text("Keep and register makes an App ID for each extension.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Reuse an App ID").font(.subheadline.weight(.semibold))
                        GlassSegmented(
                            options: [(label: "Off", value: false),
                                      (label: "On", value: true)],
                            selection: $reuseOn)
                        if reuseOn {
                            Button(opts.reuseAppID ?? "Choose App ID…") {
                                if model.appIDs.isEmpty { model.loadAppIDs() }
                                choosingID = true
                            }
                            .buttonStyle(GhostButtonStyle())
                        }
                        Text("Use this when the App ID limit is full: the app takes over an existing App ID. App IDs load only when you tap Choose.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Text("The signed IPA is deleted after installing; the saved IPA stays in the library.")
                        .font(.caption).foregroundStyle(.secondary)
                }.font(.subheadline)
            }
            Button("Sign & Install") {
                if let selected {
                    var o = opts
                    if !reuseOn { o.reuseAppID = nil }
                    model.sign(library.url(for: selected), o)
                }
            }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(selected == nil || model.busy
                      || (reuseOn && opts.reuseAppID == nil))
        }
        .sheet(isPresented: $choosingID) {
            NavigationStack {
                List {
                    if model.busy && model.appIDs.isEmpty {
                        Text("Loading App IDs…")
                    } else if model.appIDs.isEmpty {
                        Text(model.signedIn
                             ? "No App IDs on this team yet."
                             : "Sign in first (Account tab).")
                    }
                    ForEach(model.appIDs) { id in
                        Button {
                            opts.reuseAppID = id.bundleID
                            choosingID = false
                        } label: {
                            HStack(spacing: 12) {
                                AppIconView(name: id.name,
                                            iconData: id.iconData, size: 36)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(id.name).font(.body.weight(.semibold))
                                    Text(id.bundleID).font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                DaysLeftBadge(days: id.daysLeft)
                                if opts.reuseAppID == id.bundleID {
                                    Image(systemName: "checkmark.circle.fill")
                                }
                            }
                        }
                    }
                }
                .navigationTitle("Reuse an App ID")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") { choosingID = false }
                    }
                }
            }
            .presentationDetents([.medium, .large])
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
    @EnvironmentObject var theme: ThemeManager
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
                GlassSurface(shape: RoundedRectangle(
                    cornerRadius: corner, style: .continuous))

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
                        GlassSurface(shape: RoundedRectangle(
                            cornerRadius: corner,
                            style: .continuous))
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
                        theme.surfaceBorder(for: scheme),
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
