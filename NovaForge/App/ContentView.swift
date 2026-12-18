import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var state: AppState
    @State private var codeText = ""

    var body: some View {
        TabView {
            NavigationStack { HomeView() }
                .tabItem { Label("Home", systemImage: "house") }
            NavigationStack { SignInstallView() }
                .tabItem { Label("Sign", systemImage: "signature") }
            NavigationStack { WireGuardView() }
                .tabItem { Label("WireGuard", systemImage: "network") }
            NavigationStack { SettingsView() }
                .tabItem { Label("Settings", systemImage: "gearshape") }
        }
        // The 2FA sheet lives at the root, not on the account screen, so
        // it still appears if the user leaves that screen while Apple is
        // deciding whether to ask for a code.
        .sheet(isPresented: Binding(get: { state.codePrompt != nil },
                                     set: { _ in })) {
            codeSheet
                .interactiveDismissDisabled(true)
        }
    }

    private var codeSheet: some View {
        Form {
            Section {
                Text(state.codePrompt?.message
                     ?? "Enter the verification code Apple sent you.")
            }
            Section("Verification code") {
                TextField("6-digit code", text: $codeText)
                    .keyboardType(.numberPad)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("Submit Code") {
                    let code = codeText
                    codeText = ""
                    state.answerCode(code)
                }
                .disabled(codeText.isEmpty)
            }
            if let prompt = state.codePrompt, !prompt.options.isEmpty {
                Section("Other ways to get a code") {
                    ForEach(Array(prompt.options.enumerated()),
                            id: \.offset) { _, option in
                        Button(option.label) {
                            codeText = ""
                            state.answerCode(option.answer)
                        }
                    }
                }
            }
            Section {
                Button("Cancel Sign-In", role: .destructive) {
                    codeText = ""
                    state.answerCode(nil)
                }
            }
        }
    }
}

// MARK: - Home / status

struct HomeView: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        List {
            Section("Status") {
                LabeledContent("Device pairing",
                               value: state.pairedDeviceName.isEmpty
                                   ? "Not paired" : state.pairedDeviceName)
                LabeledContent("Device link", value: state.deviceStatus)
                LabeledContent("Apple ID",
                               value: state.appleEmailMasked.isEmpty
                                   ? "Not signed in" : state.appleEmailMasked)
                if let team = state.selectedTeam {
                    LabeledContent("Developer team",
                                   value: team.free ? "\(team.name) (Free)" : team.name)
                }
                LabeledContent("WireGuard loopback",
                               value: state.wgLoop.isRunning ? "Listening" : "Stopped")
                if let ipa = state.selectedIPA {
                    LabeledContent("Selected IPA",
                                   value: ipa.displayName ?? ipa.fileName)
                }
            }
            PairTunnelSection(showPairButton: true)
            Section("Setup") {
                NavigationLink {
                    PairDeviceView()
                } label: {
                    Label("Pair Device", systemImage: "iphone.radiowaves.left.and.right")
                }
                NavigationLink {
                    AccountView()
                } label: {
                    Label("Apple ID Account", systemImage: "person.crop.circle")
                }
                NavigationLink {
                    WireGuardView()
                } label: {
                    Label("WireGuard Tunnel", systemImage: "network")
                }
            }
            Section("Apps") {
                NavigationLink {
                    SignInstallView()
                } label: {
                    Label("Sign & Install IPA", systemImage: "signature")
                }
                NavigationLink {
                    AppIDsView()
                } label: {
                    Label("App IDs", systemImage: "app.badge")
                }
                NavigationLink {
                    RefreshView()
                } label: {
                    Label("Refresh Profiles", systemImage: "arrow.clockwise")
                }
            }
            Section {
                NavigationLink {
                    LogsView()
                } label: {
                    Label("Logs", systemImage: "list.bullet.rectangle")
                }
            } footer: {
                Text("NovaForge is a work-in-progress Swift port. Apple ID login, App IDs, pairing, signing, install and profile refresh are ported — see PORTING.md in the project for exact status. JIT is not ported yet.")
            }
        }
        .navigationTitle("NovaForge")
    }
}

// MARK: - Shared "not ported yet" alert helper

struct NotPortedAlert: ViewModifier {
    @Binding var message: String?

    func body(content: Content) -> some View {
        content.alert("Not ported yet",
                      isPresented: Binding(get: { message != nil },
                                           set: { if !$0 { message = nil } })) {
            Button("OK", role: .cancel) { message = nil }
        } message: {
            Text(message ?? "")
        }
    }
}

extension View {
    func notPortedAlert(message: Binding<String?>) -> some View {
        modifier(NotPortedAlert(message: message))
    }
}

// MARK: - Shared error alert helper

struct ErrorAlert: ViewModifier {
    @Binding var message: String?

    func body(content: Content) -> some View {
        content.alert("NovaForge",
                      isPresented: Binding(get: { message != nil },
                                           set: { if !$0 { message = nil } })) {
            Button("OK", role: .cancel) { message = nil }
        } message: {
            Text(message ?? "")
        }
    }
}

extension View {
    func errorAlert(message: Binding<String?>) -> some View {
        modifier(ErrorAlert(message: message))
    }
}
