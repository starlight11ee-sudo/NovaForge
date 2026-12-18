import Combine
import SwiftUI
import UIKit
import UniformTypeIdentifiers


// MARK: - Pair & Tunnel status (shared by Home, Pair, WireGuard)

/// Status rows in the shape the user asked for: Pairing
/// (Not paired / Paired, grey minus or green check), NovaForge
/// tunnel (Connected with green check when the loopback tunnel is
/// up through either tunnel app), and a Pair this iPhone button.
/// Tunnel state is re-checked on appear, every 2 seconds while
/// visible, and when the app returns to the foreground.
struct PairTunnelSection: View {
    @EnvironmentObject private var state: AppState
    @Environment(\.scenePhase) private var scenePhase
    var showPairButton: Bool = true

    private var isPaired: Bool { !state.pairedDeviceName.isEmpty }

    var body: some View {
        Section {
            HStack(spacing: 14) {
                Image(systemName: "link")
                    .foregroundStyle(.blue)
                    .frame(width: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Pairing")
                    Text(isPaired
                         ? "Paired: \(state.pairedDeviceName)"
                         : "Not paired")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if isPaired {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                        .font(.title3)
                }
            }
            HStack(spacing: 14) {
                Image(systemName: "globe")
                    .foregroundStyle(.blue)
                    .frame(width: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text("NovaForge tunnel")
                    Text(state.tunnelConnected
                         ? "Connected" : "Not connected")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    if state.tunnelConnected
                        && !state.tunnelDetail.isEmpty {
                        Text(state.tunnelDetail)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if state.tunnelConnected {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                        .font(.title3)
                }
            }
            if showPairButton {
                NavigationLink {
                    PairDeviceView()
                } label: {
                    Text("Pair this iPhone")
                        .foregroundStyle(.blue)
                }
            }
        } header: {
            Text("Pair & Tunnel")
        } footer: {
            Text("Apps signed with a free Apple ID install through the device tunnel. The tunnel needs this iPhone paired with NovaForge (one time) and the tunnel switched on in WireGuard (or the other tunnel app) — this row turns Connected when it is.")
        }
        .onAppear {
            state.refreshTunnelStatus()
        }
        .onReceive(Timer.publish(every: 2, on: .main, in: .common)
            .autoconnect()) { _ in
            state.refreshTunnelStatus()
        }
        .onChange(of: scenePhase) { phase in
            state.logs.log("app: scene phase \(phase)")
            if phase == .active {
                state.refreshTunnelStatus()
            }
        }
    }
}

/// Embeds the Picture in Picture host view (inline code preview;
/// the same layer floats over Settings while pairing).
struct PairingPiPHostRepresentable: UIViewRepresentable {
    let manager: PairingPictureInPicture

    func makeUIView(context: Context) -> PairingPiPHostView {
        manager.hostView
    }

    func updateUIView(_ uiView: PairingPiPHostView, context: Context) {
        manager.renderPreview()
    }
}

// MARK: - Pair device

struct PairDeviceView: View {
    @EnvironmentObject private var state: AppState
    @AppStorage("novaforge.pipEnabled")
    private var pipEnabled: Bool = false
    @State private var alertMessage: String?
    @State private var pairingFileURL: URL?

    var body: some View {
        List {
            PairTunnelSection(showPairButton: false)

            Section {
                LabeledContent("Status",
                               value: state.pairedDeviceName.isEmpty
                                   ? "Not paired"
                                   : "Paired: \(state.pairedDeviceName)")
                if let record = state.pairingRecord {
                    if !record.peer.model.isEmpty {
                        LabeledContent("Model", value: record.peer.model)
                    }
                    if !record.peer.udid.isEmpty {
                        LabeledContent("UDID",
                                       value: Masking.maskText(
                                           record.peer.udid,
                                           keepStart: 8, keepEnd: 4))
                    }
                }
                LabeledContent("Device link", value: state.deviceStatus)
            }

            Section {
                ZStack {
                    PairingPiPHostRepresentable(
                        manager: state.pairingPiP)
                    VStack(spacing: 6) {
                        Text(state.isPairing
                             ? "Enter this code in Settings"
                             : "NovaForge pairing")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.white)
                        if !state.pairingCode.isEmpty {
                            Text(state.pairingCode)
                                .font(.system(size: 44,
                                              weight: .bold,
                                              design: .monospaced))
                                .foregroundStyle(.white)
                        } else {
                            Text("Your 6-digit code appears here "
                                 + "before you open Settings — "
                                 + "note it first.")
                                .font(.footnote)
                                .foregroundStyle(.white.opacity(0.85))
                                .multilineTextAlignment(.center)
                        }
                    }
                    .padding(.horizontal, 16)
                }
                .frame(height: 150)
                .clipShape(RoundedRectangle(cornerRadius: 12))
                if state.pipActive {
                    Label("Code window is floating over Settings",
                          systemImage: "pip.fill")
                        .font(.subheadline)
                        .foregroundStyle(.green)
                } else if state.isPairing && !state.pipError.isEmpty {
                    Text(state.pipError)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                if state.notificationsDenied {
                    Label("Notifications are off, so the backup code notification will not arrive. You can allow them in Settings → Notifications → NovaForge.",
                          systemImage: "bell.slash")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Toggle("Floating code window (Picture in Picture)",
                       isOn: $pipEnabled)
                if state.isPairing {
                    HStack {
                        ProgressView()
                        Text(state.pairingStatus.isEmpty
                             ? "Waiting…" : state.pairingStatus)
                    }
                    Button("Cancel Pairing", role: .destructive) {
                        state.cancelPairing()
                    }
                } else {
                    Button(state.pairedDeviceName.isEmpty
                           ? "Pair this iPhone" : "Pair Again") {
                        Task { await pair() }
                    }
                }
            } header: {
                Text("Pairing")
            } footer: {
                Text("Before you start: Wi-Fi ON, Developer Mode ON (Settings → Privacy & Security → Developer Mode), and allow Local Network and Notifications when asked. If an old \"NovaForge\" entry sits under Paired Devices in Developer Mode, remove/forget it first.\n\n1. Tap Pair this iPhone — your 6-digit code appears here. Note it.\n2. Open Settings → Privacy & Security → Developer Mode → Pair with NovaForge.\n3. Enter your passcode, then type the code you noted (it also arrives as a notification).\n4. If the connection drops, tap Pair with NovaForge again in Settings — a new code will be issued.")
            }

            if !state.pairingStatus.isEmpty && !state.isPairing {
                Section {
                    Text(state.pairingStatus)
                        .foregroundStyle(.secondary)
                }
            }

            Section {
                if state.deviceConnected {
                    Button("Disconnect", role: .destructive) {
                        state.disconnectDevice()
                    }
                } else {
                    Button("Connect to Phone") {
                        Task { await connect() }
                    }
                    .disabled(state.pairedDeviceName.isEmpty || state.isBusy)
                }
            } header: {
                Text("Device link")
            } footer: {
                Text("Connecting needs the WireGuard tunnel switched ON (WireGuard tab) and NovaForge open. If connecting fails while Mobile Data is on, turn Mobile Data OFF from Control Center, connect, then turn it back ON.")
            }

            if !state.pairedDeviceName.isEmpty {
                Section {
                    Button("Prepare pairing.plist for Sharing") {
                        do {
                            pairingFileURL = try state.exportPairingFile()
                        } catch {
                            alertMessage = "\(error)"
                        }
                    }
                    if let url = pairingFileURL {
                        ShareLink(item: url) {
                            Label("Share pairing.plist",
                                  systemImage: "square.and.arrow.up")
                        }
                    }
                    Button("Forget Pairing", role: .destructive) {
                        state.forgetPairing()
                        pairingFileURL = nil
                    }
                } footer: {
                    Text("pairing.plist is the record other tools can import to talk to this device. It contains a private key — share it only with tools you trust.")
                }
            }
        }
        .navigationTitle("Pair Device")
        .errorAlert(message: $alertMessage)
        .onAppear {
            state.preparePairingNotifications()
            state.refreshTunnelStatus()
        }
    }

    private func pair() async {
        do {
            try await state.startPairing()
        } catch {
            alertMessage = "\(error)"
        }
    }

    private func connect() async {
        do {
            _ = try await state.connectDevice()
        } catch {
            alertMessage = "\(error)"
        }
    }
}

// MARK: - Apple ID account (real GrandSlam login; password never stored)

struct AccountView: View {
    @EnvironmentObject private var state: AppState
    @State private var email = ""
    @State private var password = ""
    @State private var alertMessage: String?

    var body: some View {
        Form {
            if let account = state.account {
                Section("Signed in") {
                    if !account.firstName.isEmpty || !account.lastName.isEmpty {
                        LabeledContent("Name",
                                       value: "\(account.firstName) \(account.lastName)")
                    }
                    LabeledContent("Apple ID", value: state.appleEmailMasked)
                    if account.xcodeExpiryMs > 0 {
                        LabeledContent(
                            "Xcode token expires",
                            value: Date(timeIntervalSince1970:
                                            Double(account.xcodeExpiryMs) / 1000)
                                .formatted(date: .abbreviated, time: .shortened))
                    }
                }
                Section("Developer team") {
                    if state.teams.isEmpty {
                        Button("Load Teams") {
                            Task { await loadTeams() }
                        }
                    } else {
                        Picker("Team", selection: $state.selectedTeamID) {
                            ForEach(state.teams) { team in
                                Text(team.free ? "\(team.name) (Free)" : team.name)
                                    .tag(team.id)
                            }
                        }
                        if let team = state.selectedTeam {
                            LabeledContent("Team ID", value: team.id)
                            LabeledContent("Type", value: team.kind)
                        }
                    }
                }
                Section {
                    Button("Refresh Session") {
                        Task {
                            do {
                                try await state.refreshSession()
                            } catch {
                                alertMessage = "\(error)"
                                state.logs.log("Refresh session: \(error)")
                            }
                        }
                    }
                    Button("Sign Out", role: .destructive) {
                        state.signOut()
                    }
                } footer: {
                    Text("Sign Out deletes the saved session tokens from this device. Your password was never saved.")
                }
            } else {
                Section("Apple ID") {
                    TextField("Email", text: $email)
                        .keyboardType(.emailAddress)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Password", text: $password)
                }
                Section {
                    Button {
                        let enteredEmail = email
                        let enteredPassword = password
                        password = ""
                        Task {
                            do {
                                try await state.signIn(email: enteredEmail,
                                                       password: enteredPassword)
                            } catch {
                                alertMessage = "\(error)"
                                state.logs.log("Login: \(error)")
                            }
                        }
                    } label: {
                        if state.isBusy {
                            HStack {
                                ProgressView()
                                Text(state.busyMessage.isEmpty
                                     ? "Signing in…" : state.busyMessage)
                            }
                        } else {
                            Text("Sign In")
                        }
                    }
                    .disabled(email.isEmpty || password.isEmpty || state.isBusy)
                } footer: {
                    Text("Your password is only held in memory for the sign-in attempt and is never saved or sent anywhere except Apple's sign-in proof. If Apple asks for a verification code, you will be prompted for it here.")
                }
            }
        }
        .navigationTitle("Apple ID")
        .errorAlert(message: $alertMessage)
    }

    private func loadTeams() async {
        do {
            try await state.loadTeams()
        } catch {
            alertMessage = "\(error)"
            state.logs.log("Teams: \(error)")
        }
    }
}

// MARK: - Sign & install

struct SignInstallView: View {
    @EnvironmentObject private var state: AppState
    @State private var importing = false
    @State private var alertMessage: String?
    @State private var pickedURL: URL?
    @State private var installAfterSigning = true
    @State private var reuseExisting = false
    @State private var reuseIdentifier = ""
    @State private var clash: SignClashError?

    var body: some View {
        List {
            Section {
                Button {
                    importing = true
                } label: {
                    Label("Choose IPA File", systemImage: "doc.badge.plus")
                }
            } footer: {
                Text("Pick any .ipa. It is copied into NovaForge, inspected locally, then signed with your Apple ID.")
            }

            if let ipa = state.selectedIPA {
                Section("IPA details") {
                    LabeledContent("File", value: ipa.fileName)
                    LabeledContent("Size", value: ByteCountFormatter.string(
                        fromByteCount: Int64(ipa.fileSize), countStyle: .file))
                    LabeledContent("App", value: ipa.displayName ?? ipa.appFolderName)
                    LabeledContent("Bundle ID", value: ipa.bundleID ?? "—")
                    LabeledContent("Version",
                                   value: [ipa.version, ipa.build]
                                       .compactMap { $0 }.joined(separator: " (")
                                       + (ipa.build == nil ? "" : ")"))
                    LabeledContent("Minimum iOS", value: ipa.minimumOSVersion ?? "—")
                    LabeledContent("Extensions",
                                   value: ipa.extensionNames.isEmpty
                                       ? "None" : ipa.extensionNames.joined(separator: ", "))
                    LabeledContent("Provisioning profile",
                                   value: ipa.hasEmbeddedProvisioningProfile ? "Embedded" : "None")
                }

                Section("Signing options") {
                    Toggle("Install after signing",
                           isOn: $installAfterSigning)
                    Toggle("Reuse an existing App ID",
                           isOn: $reuseExisting)
                    if reuseExisting {
                        if state.appIDs.isEmpty {
                            Button("Load App IDs") {
                                Task { await loadAppIDs() }
                            }
                        } else {
                            Picker("App ID", selection: $reuseIdentifier) {
                                Text("Choose…").tag("")
                                ForEach(state.appIDs) { app in
                                    Text(app.identifier).tag(app.identifier)
                                }
                            }
                        }
                    }
                    Toggle("Remove app extensions",
                           isOn: $state.settings.removeExtensions)
                    Toggle("Increased memory limit",
                           isOn: $state.settings.increasedMemory)
                }

                Section {
                    Button {
                        Task { await sign(allowReplace: false) }
                    } label: {
                        if state.isBusy {
                            HStack {
                                ProgressView()
                                Text(state.busyMessage.isEmpty
                                     ? "Working…" : state.busyMessage)
                            }
                        } else {
                            Text(installAfterSigning
                                 ? "Sign & Install" : "Sign Only")
                        }
                    }
                    .disabled(state.isBusy || !state.isSignedIn
                              || (reuseExisting && reuseIdentifier.isEmpty))
                    if let signed = state.signedIPAURL {
                        ShareLink(item: signed) {
                            Label("Share Signed IPA",
                                  systemImage: "square.and.arrow.up")
                        }
                    }
                } footer: {
                    Text(state.isSignedIn
                         ? "Signing uses your Apple ID team: a development certificate, an App ID per bundle (default: bundle id + team id), and a fresh provisioning profile. Installing also needs pairing done and the WireGuard tunnel ON. Free-team apps expire after 7 days — refresh them in Home → Refresh Profiles."
                         : "Sign in with your Apple ID first (Home → Apple ID Account).")
                }
            }

            if !state.certSummaries.isEmpty {
                Section("Certificates — revoke one to make room") {
                    ForEach(state.certSummaries) { cert in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(cert.name.isEmpty ? "Certificate" : cert.name)
                                .font(.body.weight(.semibold))
                            Text("Serial \(Masking.maskText(cert.serial, keepStart: 4, keepEnd: 4))"
                                 + (cert.current ? " · NovaForge's key" : ""))
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        .swipeActions {
                            Button("Revoke", role: .destructive) {
                                Task { await revoke(cert.serial) }
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle("Sign & Install")
        .fileImporter(isPresented: $importing,
                      allowedContentTypes: [UTType(filenameExtension: "ipa") ?? .data],
                      allowsMultipleSelection: false) { result in
            switch result {
            case .success(let urls):
                guard let url = urls.first else { return }
                importIPA(url)
            case .failure(let error):
                alertMessage = "\(error)"
            }
        }
        .alert("Replace installed app?",
               isPresented: Binding(get: { clash != nil },
                                    set: { if !$0 { clash = nil } })) {
            Button("Replace", role: .destructive) {
                clash = nil
                Task { await sign(allowReplace: true) }
            }
            Button("Cancel", role: .cancel) { clash = nil }
        } message: {
            Text(clash?.description ?? "")
        }
        .errorAlert(message: $alertMessage)
        .task {
            if state.isSignedIn && state.appIDs.isEmpty {
                await loadAppIDs()
            }
        }
    }

    private func importIPA(_ url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            // Copy into the sandbox so signing can read it later
            // without the security-scoped grant.
            let imports = NovaForgePaths.home
                .appendingPathComponent("imports", isDirectory: true)
            try FileManager.default.createDirectory(
                at: imports, withIntermediateDirectories: true)
            let copy = imports.appendingPathComponent(url.lastPathComponent)
            try? FileManager.default.removeItem(at: copy)
            try FileManager.default.copyItem(at: url, to: copy)
            let info = try IPAInspector.inspect(url: copy)
            state.selectedIPA = info
            state.signedIPAURL = nil
            pickedURL = copy
            state.logs.log("Inspected IPA \(info.fileName) (\(info.bundleID ?? "?"))")
        } catch {
            alertMessage = "\(error)"
            state.logs.log("IPA import failed: \(error)")
        }
    }

    private func sign(allowReplace: Bool) async {
        guard let url = pickedURL else { return }
        var options = SignOptions()
        options.install = installAfterSigning
        options.reuseIdentifier = reuseExisting ? reuseIdentifier : ""
        options.removeExtensions = state.settings.removeExtensions
        options.increasedMemory = state.settings.increasedMemory
        options.allowReplace = allowReplace
        do {
            _ = try await state.signIPA(at: url, options: options)
        } catch let error as SignClashError {
            clash = error
        } catch {
            alertMessage = "\(error)"
        }
    }

    private func loadAppIDs() async {
        do {
            try await state.loadAppIDs()
        } catch {
            state.logs.log("App IDs: \(error)")
        }
    }

    private func revoke(_ serial: String) async {
        do {
            try await state.revokeCertificate(serial: serial)
        } catch {
            alertMessage = "\(error)"
        }
    }
}

// MARK: - App IDs (real developer-portal data)

struct AppIDsView: View {
    @EnvironmentObject private var state: AppState
    @State private var alertMessage: String?
    @State private var loading = false
    @State private var newIdentifier = ""
    @State private var newName = ""

    var body: some View {
        List {
            if !state.isSignedIn {
                Section {
                    Text("Sign in with your Apple ID first (Home → Apple ID Account), then come back here.")
                        .foregroundStyle(.secondary)
                }
            } else {
                if state.teams.count > 1 {
                    Section("Team") {
                        Picker("Team", selection: $state.selectedTeamID) {
                            ForEach(state.teams) { team in
                                Text(team.free ? "\(team.name) (Free)" : team.name)
                                    .tag(team.id)
                            }
                        }
                    }
                }
                Section {
                    if loading {
                        HStack {
                            ProgressView()
                            Text("Loading App IDs…")
                        }
                    } else if state.appIDs.isEmpty {
                        Text("No App IDs loaded yet.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(state.appIDs) { app in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(app.identifier)
                                .font(.body.weight(.semibold))
                            if !app.name.isEmpty {
                                Text(app.name)
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                            Text(expiryText(app))
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        .swipeActions {
                            Button("Delete", role: .destructive) {
                                Task { await delete(app) }
                            }
                        }
                    }
                } header: {
                    Text("App IDs")
                } footer: {
                    Text("Free teams can hold 10 App IDs at a time; each expires 7 days after creation. Swipe an App ID to delete it and free a slot.")
                }
                Section {
                    Button(loading ? "Loading…" : "Load App IDs") {
                        Task { await load() }
                    }
                    .disabled(loading)
                }
                Section("Create App ID") {
                    TextField("Bundle ID (e.g. com.example.app)",
                              text: $newIdentifier)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Name", text: $newName)
                    Button("Create") {
                        Task { await create() }
                    }
                    .disabled(newIdentifier.trimmingCharacters(
                        in: .whitespaces).isEmpty || loading)
                }
            }
        }
        .navigationTitle("App IDs")
        .errorAlert(message: $alertMessage)
        .task {
            if state.isSignedIn && state.appIDs.isEmpty {
                await load()
            }
        }
    }

    private func expiryText(_ app: PortalAppID) -> String {
        guard let days = app.daysLeft else {
            return "No expiry"
        }
        if days < 0 { return "Expired" }
        if days == 0 { return "Expires today" }
        return days == 1 ? "Expires in 1 day" : "Expires in \(days) days"
    }

    private func load() async {
        loading = true
        do {
            try await state.loadAppIDs()
        } catch {
            alertMessage = "\(error)"
            state.logs.log("App IDs: \(error)")
        }
        loading = false
    }

    private func create() async {
        loading = true
        do {
            try await state.createAppID(
                identifier: newIdentifier.trimmingCharacters(in: .whitespaces),
                name: newName.isEmpty ? newIdentifier : newName)
            newIdentifier = ""
            newName = ""
        } catch {
            alertMessage = "\(error)"
            state.logs.log("Create App ID: \(error)")
        }
        loading = false
    }

    private func delete(_ app: PortalAppID) async {
        do {
            try await state.deleteAppID(app)
        } catch {
            alertMessage = "\(error)"
            state.logs.log("Delete App ID: \(error)")
        }
    }
}

// MARK: - Refresh

struct RefreshView: View {
    @EnvironmentObject private var state: AppState
    @State private var alertMessage: String?
    @State private var summary: String?
    @State private var loadingApps = false

    var body: some View {
        List {
            Section {
                Button {
                    Task { await refresh() }
                } label: {
                    if state.isBusy {
                        HStack {
                            ProgressView()
                            Text(state.busyMessage.isEmpty
                                 ? "Refreshing…" : state.busyMessage)
                        }
                    } else {
                        Text("Refresh All Profiles")
                    }
                }
                .disabled(state.isBusy || !state.isSignedIn
                          || state.pairedDeviceName.isEmpty)
                Button(loadingApps ? "Loading…" : "Load Installed Apps") {
                    Task { await loadApps() }
                }
                .disabled(loadingApps || state.pairedDeviceName.isEmpty)
            } footer: {
                Text("Free Apple ID profiles expire after 7 days. Refresh installs a fresh profile for every app signed with this Apple ID — no re-signing, app data is kept. Needs: signed in, paired, WireGuard tunnel ON, NovaForge open. Refresh within 6 days, every week.")
            }

            if let summary = summary {
                Section("Result") {
                    Text(summary)
                }
            }

            if !state.installedApps.isEmpty {
                Section("Installed apps (\(state.installedApps.count))") {
                    ForEach(state.installedApps) { app in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(app.name.isEmpty ? app.bundleID : app.name)
                                .font(.body.weight(.semibold))
                            Text(app.bundleID
                                 + (app.version.isEmpty
                                    ? "" : " · \(app.version)"))
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .navigationTitle("Refresh")
        .errorAlert(message: $alertMessage)
    }

    private func refresh() async {
        summary = nil
        do {
            summary = try await state.refreshProfiles()
        } catch {
            alertMessage = "\(error)"
        }
    }

    private func loadApps() async {
        loadingApps = true
        do {
            try await state.loadInstalledApps()
        } catch {
            alertMessage = "\(error)"
        }
        loadingApps = false
    }
}

// MARK: - WireGuard

struct WireGuardView: View {
    @EnvironmentObject private var state: AppState
    @State private var copied = false

    var body: some View {
        List {
            PairTunnelSection(showPairButton: true)
            Section("Loopback server") {
                LabeledContent("Status",
                               value: state.wgLoop.isRunning
                                   ? "Listening on 127.0.0.1:51820" : "Stopped")
                LabeledContent("Packets looped", value: "\(state.wgLoop.packets)")
                if let error = state.wgLoop.lastError {
                    Text(error).foregroundStyle(.red)
                }
                if state.wgLoop.isRunning {
                    Button("Stop Server", role: .destructive) {
                        state.wgLoop.stop()
                        state.logs.log("wg: stopped")
                    }
                } else {
                    Button("Start Server") {
                        state.wgLoop.start()
                    }
                }
            }
            Section {
                Text(WGLoop.clientConfig)
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
                Button {
                    UIPasteboard.general.string = WGLoop.clientConfig
                    copied = true
                } label: {
                    Label(copied ? "Copied" : "Copy Config",
                          systemImage: copied ? "checkmark" : "doc.on.doc")
                }
                ShareLink(item: WGLoop.clientConfig) {
                    Label("Share Config", systemImage: "square.and.arrow.up")
                }
            } header: {
                Text("WireGuard tunnel config")
            } footer: {
                Text("Add this config as a tunnel in the WireGuard app, switch it on, and keep NovaForge open with the server running. This is the same loopback config SideStore-style tools publish; the keys are shipped constants, not personal keys.")
            }
        }
        .navigationTitle("WireGuard")
    }
}

// MARK: - Logs

struct LogsView: View {
    @EnvironmentObject private var state: AppState
    @State private var copied: Bool = false

    var body: some View {
        List {
            if state.logs.lines.isEmpty {
                Text("No log lines yet.").foregroundStyle(.secondary)
            }
            ForEach(Array(state.logs.lines.enumerated()), id: \.offset) { _, line in
                Text(line)
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
            }
        }
        .navigationTitle("Logs")
        .toolbar {
            Button(copied ? "Copied" : "Copy Logs") {
                UIPasteboard.general.string =
                    state.logs.fullText()
                copied = true
            }
            .disabled(state.logs.lines.isEmpty)
            Button("Clear") { state.logs.clear() }
        }
    }
}

// MARK: - Settings

struct SettingsView: View {
    @EnvironmentObject private var state: AppState
    @State private var alertMessage: String?
    @State private var certURL: URL?
    @State private var certPassword: String = ""

    var body: some View {
        Form {
            Section("Appearance") {
                Picker("Theme", selection: $state.settings.theme) {
                    Text("System").tag("system")
                    Text("Light").tag("light")
                    Text("Dark").tag("dark")
                }
                Toggle("OLED black", isOn: $state.settings.oled)
            }
            Section("Signing defaults") {
                Toggle("Increased memory limit", isOn: $state.settings.increasedMemory)
                Toggle("Remove app extensions", isOn: $state.settings.removeExtensions)
            }
            Section("Anisette") {
                TextField("Server (empty = automatic)", text: $state.settings.anisette)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            Section {
                NavigationLink {
                    LogsView()
                } label: {
                    Label("Logs", systemImage: "list.bullet.rectangle")
                }
            }
            Section("Certificate") {
                Button("Export Certificate (.p12)") {
                    Task { await exportCert() }
                }
                .disabled(!state.isSignedIn || state.isBusy)
                if let url = certURL {
                    ShareLink(item: url) {
                        Label("Share NovaForge-Certificate.p12",
                              systemImage: "square.and.arrow.up")
                    }
                    LabeledContent("Password", value: certPassword)
                        .textSelection(.enabled)
                }
            }
            Section {
                Text("NovaForge is a Swift port-in-progress of an open-source Python tool. See PORTING.md and LICENSE in the project.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("Settings")
        .errorAlert(message: $alertMessage)
    }

    private func exportCert() async {
        do {
            let exported = try await state.exportCertificateP12()
            certURL = exported.url
            certPassword = exported.password
        } catch {
            alertMessage = "\(error)"
            state.logs.log("Export certificate: \(error)")
        }
    }
}
