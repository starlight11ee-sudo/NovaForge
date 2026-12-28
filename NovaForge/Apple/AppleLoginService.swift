import SwiftUI

@MainActor
final class AppleLoginService: ObservableObject {
    enum Phase: Equatable { case idle, working(String), needsCode, signedIn(String), failed(String) }

    @Published var phase: Phase = .idle
    @Published var prompt: CodePrompt?
    private(set) var account: Account?
    private var continuation: CheckedContinuation<String?, Never>?
    private var running = false
    private var loginTask: Task<Void, Never>?
    private var gs: GrandSlam?
    private var cachedTeam: Team?

    init() {
        // Identity embedded by the Python signer (signing key + Apple
        // session) imports before anything reads the stored identity,
        // so this install opens paired, signed in, and on the same
        // certificate -- no re-pairing, no re-login, no revoke prompt.
        SigningKey.importBundledIfNeeded()
        Account.importBundledSessionIfNeeded()
        if let a = Account.load() { account = a; phase = .signedIn(a.email) }
    }

    var busy: Bool { if case .working = phase { return true }; if case .needsCode = phase { return true }; return false }

    func login(email: String, password: String) {
        guard !running else { return }
        running = true
        Diagnostics.logApple("--- sign-in started ---")
        phase = .working("Signing in to Apple")
        loginTask = Task {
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
            running = false; loginTask = nil
        }
    }

    /// Stops the identity retries between attempts (an attempt already
    /// talking to Apple finishes first).
    func cancelLogin() { loginTask?.cancel() }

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
        if !a.tokenFresh {
            do { try await g.appToken(&a) } catch LoginError.identityRefused(let w) {
                g.anisette.forget(); gs = nil
                let message = "Apple refused the saved sign-in identity (\(w)). Sign in again: NovaForge will try new identities automatically."
                phase = .failed(message)
                throw LoginError.other(message)
            }
            a.save(); account = a
        }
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
