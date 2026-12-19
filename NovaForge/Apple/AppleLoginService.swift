import SwiftUI

@MainActor
final class AppleLoginService: ObservableObject {
    enum Phase: Equatable { case idle, working(String), needsCode, signedIn(String), failed(String) }

    @Published var phase: Phase = .idle
    @Published var prompt: CodePrompt?
    private(set) var account: Account?
    private var continuation: CheckedContinuation<String?, Never>?
    private var running = false
    private var gs: GrandSlam?
    private var cachedTeam: Team?

    init() {
        if let a = Account.load() { account = a; phase = .signedIn(a.email) }
    }

    var busy: Bool { if case .working = phase { return true }; if case .needsCode = phase { return true }; return false }

    func login(email: String, password: String) {
        guard !running else { return }
        running = true
        Diagnostics.logApple("--- sign-in started ---")
        phase = .working("Signing in to Apple")
        Task {
            do {
                let (g, acct) = try await GrandSlam.login(
                    email: email, password: password,
                    ask: { [weak self] p in await self?.ask(p) },
                    status: { [weak self] s in Task { @MainActor in self?.phase = .working(s) } })
                acct.save()
                gs = g; account = acct; cachedTeam = nil
                phase = .signedIn(acct.email)
                Diagnostics.logApple("signed in; Xcode token \(acct.xcodeToken.isEmpty ? "missing" : "ok")")
            } catch {
                prompt = nil
                phase = .failed(error.localizedDescription)
                Diagnostics.logApple("sign-in failed: \(error.localizedDescription)")
            }
            running = false
        }
    }

    private func ask(_ p: CodePrompt) async -> String? {
        await withCheckedContinuation { (cont: CheckedContinuation<String?, Never>) in
            continuation = cont
            prompt = p
            phase = .needsCode
        }
    }

    /// The user's answer: the digits, an option's answer string, or nil to cancel.
    func answer(_ text: String?) {
        let c = continuation
        continuation = nil; prompt = nil
        if text != nil { phase = .working("Checking with Apple") }
        c?.resume(returning: text)
    }

    func signOut() {
        Account.delete(); account = nil; gs = nil; cachedTeam = nil; phase = .idle
    }

    // MARK: developer services

    /// A portal client on the live session, resumed from the Keychain after a relaunch; the Xcode token is renewed when it is about to expire.
    func portal() async throws -> Portal {
        guard account != nil else { throw LoginError.other("Sign in first") }
        if gs == nil {
            let (g, a) = try await GrandSlam.resume()
            gs = g; account = a
        }
        guard let g = gs, var a = account else { throw LoginError.other("Sign in first") }
        if !a.tokenFresh { try await g.appToken(&a); a.save(); account = a }
        return Portal(gs: g, account: a)
    }

    func team(_ portal: Portal) async throws -> Team {
        if let t = cachedTeam { return t }
        let all = try await portal.teams()
        guard let t = all.first else { throw PortalError(message: "This Apple ID has no developer team") }
        cachedTeam = t
        return t
    }
}
