import Foundation

/// GrandSlam (gsa.apple.com): URL bag, SRP-6a sign-in (s2k / s2k_fo), the
/// second factor (trusted devices, or a trusted number texted or called),
/// and the Xcode app token the developer services take. The password never
/// leaves this device and is never stored: it only feeds PBKDF2 and the
/// SRP proof.

public enum LoginError: Error, CustomStringConvertible {
    /// -20101 / -20970 / -22406, with Apple's own words. -22406 can also
    /// mean Apple is throttling, or did not believe the anisette identity.
    case wrongPassword(String)
    /// Apple refused this anisette identity (-80045/-80046/-23782/-22410).
    case identityRefused(String)
    /// Apple's front end answered HTTP 503: it refuses the client claimed.
    case serviceRefused(String)
    /// Apple asked for a code and could not send one.
    case noCode(String)
    /// Retrying cannot help now (429, locked account).
    case stop(String)
    case cancelled
    case other(String)

    public var description: String {
        switch self {
        case .wrongPassword(let what):
            return "Apple rejected the email or password (\(what)). If they are right, "
                + "Apple may be limiting sign-ins: wait a while"
        case .identityRefused(let what):
            return "Apple refused the sign-in identity (\(what))"
        case .serviceRefused(let what):
            return "Apple's sign-in server refused every client NovaForge can claim "
                + "to be (\(what)). Try again later or update NovaForge"
        case .noCode(let what):
            return "Apple could not send a verification code (\(what)). Add a trusted "
                + "phone number at account.apple.com, or wait a while and try again"
        case .stop(let what):
            return what
        case .cancelled:
            return "sign-in cancelled"
        case .other(let what):
            return what
        }
    }

    /// The raw detail Apple (or the failing step) gave, for logging.
    var detail: String {
        switch self {
        case .wrongPassword(let what), .identityRefused(let what),
             .serviceRefused(let what), .noCode(let what),
             .stop(let what), .other(let what):
            return what
        case .cancelled:
            return "sign-in cancelled"
        }
    }
}

public struct GrandSlamError: Error, CustomStringConvertible {
    public let message: String

    public init(_ message: String) {
        self.message = message
    }

    public var description: String { message }
}

/// What a signed-in account keeps (no password).
public struct Account {
    public var email: String
    public var adsid: String
    public var idmsToken: String
    public var sessionKey: Data
    public var c: Data
    public var firstName: String
    public var lastName: String
    public var xcodeToken: String
    public var xcodeExpiryMs: Int64

    public init(email: String = "", adsid: String = "", idmsToken: String = "",
                sessionKey: Data = Data(), c: Data = Data(),
                firstName: String = "", lastName: String = "",
                xcodeToken: String = "", xcodeExpiryMs: Int64 = 0) {
        self.email = email
        self.adsid = adsid
        self.idmsToken = idmsToken
        self.sessionKey = sessionKey
        self.c = c
        self.firstName = firstName
        self.lastName = lastName
        self.xcodeToken = xcodeToken
        self.xcodeExpiryMs = xcodeExpiryMs
    }

    public func save() throws {
        let stored: [String: Any] = [
            "email": email,
            "adsid": adsid,
            "GsIdmsToken": idmsToken,
            "sk": sessionKey,
            "c": c,
            "firstName": firstName,
            "lastName": lastName,
            "xcodeToken": xcodeToken,
            "xcodeExpiry": NSNumber(value: xcodeExpiryMs),
        ]
        try NovaForgePaths.writePrivate(Plist.serialize(stored),
                                        to: NovaForgePaths.file("account.plist"))
    }

    public static func load() -> Account? {
        guard let data = try? Data(contentsOf: NovaForgePaths.file("account.plist")),
              let stored = Plist.parse(data) else {
            return nil
        }
        let account = Account(
            email: Plist.string(stored, "email"),
            adsid: Plist.string(stored, "adsid"),
            idmsToken: Plist.string(stored, "GsIdmsToken"),
            sessionKey: Plist.data(stored, "sk") ?? Data(),
            c: Plist.data(stored, "c") ?? Data(),
            firstName: Plist.string(stored, "firstName"),
            lastName: Plist.string(stored, "lastName"),
            xcodeToken: Plist.string(stored, "xcodeToken"),
            xcodeExpiryMs: Int64(Plist.int(stored, "xcodeExpiry") ?? 0))
        return account.email.isEmpty ? nil : account
    }

    public var tokenFresh: Bool {
        Double(xcodeExpiryMs) > Date().timeIntervalSince1970 * 1000 + 10 * 60 * 1000
    }
}

/// What the user is asked: where the code went, and the other ways
/// (answer, label): a trusted number texted ("text:<id>") or called
/// ("call:<id>"), the trusted devices ("devices"), the same way again
/// ("again"). Answering with the 6-digit code itself submits it; answering
/// nil cancels sign-in.
public struct CodeOption {
    public let answer: String
    public let label: String

    public init(answer: String, label: String) {
        self.answer = answer
        self.label = label
    }
}

public struct CodePrompt {
    public let message: String
    public let options: [CodeOption]

    public init(message: String, options: [CodeOption]) {
        self.message = message
        self.options = options
    }
}

public typealias CodeAsk = (CodePrompt) async -> String?

/// A tiny async mutex, so anisette header requests stay serialized (as the
/// original lock kept them) without holding a lock across an await.
private final class AsyncGate {
    private var locked = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private let lock = NSLock()

    func acquire() async {
        lock.lock()
        if !locked {
            locked = true
            lock.unlock()
            return
        }
        lock.unlock()
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            lock.lock()
            if !locked {
                locked = true
                lock.unlock()
                continuation.resume()
            } else {
                waiters.append(continuation)
                lock.unlock()
            }
        }
    }

    func release() {
        lock.lock()
        if waiters.isEmpty {
            locked = false
            lock.unlock()
        } else {
            let next = waiters.removeFirst()
            lock.unlock()
            next.resume()
        }
    }
}

public final class GrandSlam {
    public static let urlBag = "https://gsa.apple.com/grandslam/GsService2/lookup"

    public let http: HTTPClient
    public let anisette: AnisetteClient
    public let info: AnisetteInfo
    private var bag: [String: Any]
    private var recent: (at: TimeInterval, headers: AnisetteHeaders)?
    private let gate = AsyncGate()

    public init(server: String, advertised: AnisetteInfo,
                claim: AnisetteClaim) async throws {
        // Fresh connection per request: gsa.apple.com has answered
        // reused connections with 5xx (see HTTPClient).
        http = HTTPClient(timeout: 60, fresh: true)
        guard let client = AnisetteClient(server: server, advertised: advertised,
                                          claim: claim) else {
            throw GrandSlamError("\(server) cannot sign in as \(claim.rawValue)")
        }
        anisette = client
        info = client.info
        bag = [:]
        let result: HTTPResult
        do {
            result = try await http.get(
                url: Self.urlBag,
                headers: Self.makeBaseHeaders(info: info, asJSON: false))
        } catch {
            throw GrandSlamError("gsa.apple.com: \(error)")
        }
        guard let parsed = Plist.parse(result.data) else {
            throw GrandSlamError("URL bag: not a plist (HTTP \(result.status))")
        }
        guard let urls = Plist.dict(parsed, "urls") else {
            throw GrandSlamError("URL bag without urls")
        }
        bag = urls
    }

    private static func makeBaseHeaders(info: AnisetteInfo,
                                        asJSON: Bool) -> [String: String] {
        let kind = asJSON ? "application/json" : "text/x-xml-plist"
        return [
            "Content-Type": kind,
            "Accept": kind,
            "X-Mme-Client-Info": info.clientInfo,
            "User-Agent": info.userAgent,
            "X-Xcode-Version": "14.2 (14C18)",
            "X-Apple-App-Info": "com.apple.gs.xcode.auth",
        ]
    }

    public func baseHeaders(asJSON: Bool) -> [String: String] {
        Self.makeBaseHeaders(info: info, asJSON: asJSON)
    }

    public func url(_ key: String) throws -> String {
        guard let value = Plist.optString(bag, key) else {
            throw GrandSlamError("Apple's URL bag has no \(key)")
        }
        return value
    }

    public func plistPost(url: String, body: [String: Any],
                          extra: [String: String] = [:]) async throws -> [String: Any] {
        var headers = baseHeaders(asJSON: false)
        for (name, value) in extra {
            headers[name] = value
        }
        let data = Plist.serialize(body)
        // A 429 is often momentary: ask again after 2 s and 5 s.
        var result: HTTPResult?
        let delays: [Int?] = [2, 5, nil]
        for delay in delays {
            do {
                result = try await http.post(url: url, headers: headers, body: data)
            } catch {
                throw GrandSlamError("\(error)")
            }
            if let current = result, current.status == 429, let wait = delay {
                NovaLog.log("gsa: 429 from Apple; asking again in \(wait) s")
                try? await Task.sleep(nanoseconds: UInt64(wait) * 1_000_000_000)
                continue
            }
            break
        }
        guard let answer = result else {
            throw GrandSlamError("no answer from Apple")
        }
        if !answer.ok {
            // GrandSlam explains some refusals (401) in a plist with a Status.
            if let parsed = Plist.parse(answer.data),
               let response = Plist.dict(parsed, "Response"),
               response["Status"] != nil {
                NovaLog.log("gsa: HTTP \(answer.status) with a Status")
                return response
            }
            let text = String(decoding: answer.data.prefix(200), as: UTF8.self)
            throw GrandSlamError("HTTP \(answer.status) from Apple: \(text)")
        }
        guard let parsed = Plist.parse(answer.data) else {
            let text = String(decoding: answer.data.prefix(200), as: UTF8.self)
            throw GrandSlamError("Apple answered with something that is not a plist: \(text)")
        }
        if let response = Plist.dict(parsed, "Response") {
            return response
        }
        return parsed
    }

    public func headers() async throws -> AnisetteHeaders {
        await gate.acquire()
        defer { gate.release() }
        return try await anisette.headers(http: http, gs: self)
    }

    /// Headers for the developer services, reused for 30 s: a refresh asks
    /// for many profiles at once, and each new set costs the anisette
    /// server a round trip.
    public func portalHeaders() async throws -> AnisetteHeaders {
        await gate.acquire()
        defer { gate.release() }
        let now = ProcessInfo.processInfo.systemUptime
        if let cached = recent, now - cached.at < 30 {
            return cached.headers
        }
        let fresh = try await anisette.headers(http: http, gs: self)
        recent = (at: now, headers: fresh)
        return fresh
    }

    public func resync(sim: String) async throws -> AnisetteHeaders {
        await gate.acquire()
        defer { gate.release() }
        return try await anisette.headers(http: http, gs: self, sim: sim)
    }
}

public enum GrandSlamLogin {
    /// The anisette server list read for extra candidates (kinds 1 and 2:
    /// Windows- and macOS-library servers).
    static let serverList = "https://servers.sidestore.io/servers.json"

    // MARK: - Entry points

    /// Signs in through every server and claim in turn until one works.
    ///
    /// * HTTP 503 from Apple, or -80045/-80046/-23782/-22410: Apple refused
    ///   that client or identity before looking at the password; the next
    ///   claim or server is tried. A claim refused with 503 on two servers
    ///   is skipped after that.
    /// * No code: the other claim is tried; that claim is not tried again
    ///   on other servers (Apple decides it by the client).
    /// * Wrong credentials stop at once: more attempts with the same
    ///   password risk a lock. 429 and a locked account stop at once too.
    public static func login(email: String, password: String,
                             settings: NovaForgeSettings,
                             ask: @escaping CodeAsk,
                             status: @escaping (String) -> Void) async throws -> (GrandSlam, Account) {
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var last = LoginError.other("no anisette server answered")
        var refused: [AnisetteClaim] = []
        var noCodeClaims: [AnisetteClaim] = []
        var attempts = 0
        let route = savedRoute()
        for server in await candidateServers(settings: settings) {
            let advertised: AnisetteInfo
            do {
                advertised = try await Anisette.advertised(
                    http: HTTPClient(timeout: 30), server: server)
            } catch {
                NovaLog.log("gsa: \(error)")
                last = .other("\(error)")
                continue
            }
            var claims = AnisetteClaim.all
            if let route = route, route.server == server {
                claims.removeAll { $0 == route.claim }
                claims.insert(route.claim, at: 0)
            }
            for claim in claims {
                if refused.filter({ $0 == claim }).count >= 2
                    || noCodeClaims.contains(claim) {
                    continue
                }
                let gs: GrandSlam
                do {
                    gs = try await GrandSlam(server: server, advertised: advertised,
                                             claim: claim)
                } catch {
                    NovaLog.log("gsa: \(error)")
                    continue
                }
                var host = server
                if host.hasPrefix("https://") {
                    host = String(host.dropFirst("https://".count))
                }
                attempts += 1
                status(attempts == 1
                    ? "Signing in to Apple"
                    : "Signing in to Apple (attempt \(attempts))")
                NovaLog.log("gsa: trying \(host) as \(claim.rawValue) (\(gs.info.clientInfo))")
                do {
                    let account = try await loginOn(gs: gs, email: trimmedEmail,
                                                    password: password, ask: ask)
                    saveRoute(server: server, claim: claim)
                    return (gs, account)
                } catch let error as LoginError {
                    switch error {
                    case .serviceRefused:
                        NovaLog.log("gsa: \(host) as \(claim.rawValue): \(error.detail)")
                        refused.append(claim)
                        last = error
                    case .noCode:
                        NovaLog.log("gsa: \(host) as \(claim.rawValue): "
                            + "Apple sent no code (\(error.detail))")
                        noCodeClaims.append(claim)
                        last = error
                    case .identityRefused:
                        NovaLog.log("gsa: \(host) as \(claim.rawValue): "
                            + "identity refused (\(error.detail))")
                        gs.anisette.forget()
                        last = error
                    case .wrongPassword:
                        throw error
                    case .stop:
                        throw error
                    case .cancelled:
                        throw error
                    case .other:
                        NovaLog.log("gsa: \(host) as \(claim.rawValue): \(error)")
                        last = error
                    }
                } catch {
                    NovaLog.log("gsa: \(host) as \(claim.rawValue): \(error)")
                    last = .other("\(error)")
                }
            }
        }
        throw last
    }

    /// Reuses the saved session: refreshes the Xcode token without a
    /// password, through the server and claim that signed in (the token
    /// belongs to that anisette identity).
    public static func resume(settings: NovaForgeSettings) async throws -> (GrandSlam, Account) {
        guard var account = Account.load() else {
            throw GrandSlamError("not signed in")
        }
        let route = savedRoute()
            ?? (server: Anisette.chosen(settings: settings) ?? Anisette.servers[0],
                claim: AnisetteClaim.advertised)
        let advertised = try await Anisette.advertised(
            http: HTTPClient(timeout: 30), server: route.server)
        let gs = try await GrandSlam(server: route.server, advertised: advertised,
                                     claim: route.claim)
        if !account.tokenFresh {
            do {
                try await appToken(gs: gs, account: &account)
            } catch let error as LoginError {
                throw GrandSlamError("\(error)")
            }
            try? account.save()
        }
        return (gs, account)
    }

    // MARK: - Saved route and candidate servers

    private static func saveRoute(server: String, claim: AnisetteClaim) {
        try? NovaForgePaths.writePrivate(
            Data("\(server)\n\(claim.rawValue)".utf8),
            to: NovaForgePaths.file("anisette-server"))
    }

    /// (server, claim) that signed in last, or nil.
    static func savedRoute() -> (server: String, claim: AnisetteClaim)? {
        guard let data = try? Data(contentsOf: NovaForgePaths.file("anisette-server")),
              let text = String(data: data, encoding: .utf8) else {
            return nil
        }
        let lines = text.components(separatedBy: "\n").map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard let first = lines.first, !first.isEmpty else {
            return nil
        }
        var claim = AnisetteClaim.advertised
        if lines.count > 1, let parsed = AnisetteClaim(rawValue: lines[1]) {
            claim = parsed
        }
        return (server: first, claim: claim)
    }

    /// The server chosen in settings alone; else the saved server first,
    /// then the built-in ones, then macOS- and Windows-library servers from
    /// the live list (kind 2 and 1) not known yet.
    private static func candidateServers(settings: NovaForgeSettings) async -> [String] {
        if let chosen = Anisette.chosen(settings: settings) {
            return [chosen]
        }
        var out: [String] = []
        if let route = savedRoute() {
            out.append(route.server)
        }
        for server in Anisette.servers where !out.contains(server) {
            out.append(server)
        }
        var listed: [[String: Any]] = []
        if let result = try? await HTTPClient(timeout: 10).get(url: serverList) {
            listed = Plist.array(JSONDict.parseJSON(result.data), "servers")
        }
        for entry in listed {
            guard let kind = Plist.int(entry, "kind"), kind == 1 || kind == 2,
                  var address = Plist.optString(entry, "address") else {
                continue
            }
            while address.hasSuffix("/") {
                address.removeLast()
            }
            if address.hasPrefix("https://") && !out.contains(address) {
                out.append(address)
            }
        }
        return out
    }

    // MARK: - Shared helpers

    private static func check(_ response: [String: Any]) throws {
        let status = Plist.dict(response, "Status") ?? [:]
        let code = Plist.int(status, "ec") ?? 0
        if code == 0 { return }
        let what = "\(code) \(Plist.string(status, "em"))"
        NovaLog.log("gsa: Apple answered \(what)")
        switch code {
        case -20101, -20970, -22406:
            throw LoginError.wrongPassword(what)
        case -80045, -80046, -23782, -22410:
            // -22410: an identity provisioned under another client info.
            throw LoginError.identityRefused(what)
        case -20209:
            throw LoginError.stop(
                "Apple locked this Apple Account for security reasons (\(what)); "
                + "unlock it at iforgot.apple.com")
        default:
            throw LoginError.other("Apple error \(what)")
        }
    }

    private static func requestBody(_ request: [String: Any]) -> [String: Any] {
        ["Header": ["Version": "1.0.1"], "Request": request]
    }

    /// HTTP failures from gsa.apple.com: a 503 is Apple refusing the
    /// request before it reads the anisette data, and a 429 left after the
    /// retries is throttling, so no other server would do better.
    private static func gsaFailure(_ error: Error) -> LoginError {
        let text = "\(error)"
        if text.contains("HTTP 503") {
            return .serviceRefused("HTTP 503")
        }
        if text.contains("HTTP 429") {
            return .stop("Apple is limiting sign-ins for this account or network. "
                + "Wait a while: every attempt can extend the wait")
        }
        return .other(text)
    }

    private static func post(gs: GrandSlam, url: String,
                             body: [String: Any]) async throws -> [String: Any] {
        do {
            return try await gs.plistPost(url: url, body: body)
        } catch {
            throw gsaFailure(error)
        }
    }

    /// Runs a step, turning any non-LoginError failure into `.other`.
    private static func other<T>(_ work: () async throws -> T) async throws -> T {
        do {
            return try await work()
        } catch let error as LoginError {
            throw error
        } catch {
            throw LoginError.other("\(error)")
        }
    }

    // MARK: - SRP sign-in

    private enum SRPStage {
        case loggedIn([String: Any])
        /// Code from the trusted devices; `sent` means Apple pushed one
        /// already (hsc 409).
        case devices([String: Any], sent: Bool)
        case phone([String: Any])
    }

    private static func srpLogin(gs: GrandSlam, email: String,
                                 password: String) async throws -> SRPStage {
        let url = try await other { try gs.url("gsService") }
        var headers = try await other { try await gs.headers() }
        let client = SRPClient(group: SRPGroup.grandSlam)

        func initBody(_ h: AnisetteHeaders) -> [String: Any] {
            requestBody([
                "A2k": client.publicKey(),
                "cpd": h.cpd(),
                "o": "init",
                "ps": ["s2k", "s2k_fo"],
                "u": email,
            ])
        }

        var r1 = try await post(gs: gs, url: url, body: initBody(headers))
        // Windows-library servers get hsc 434 (-22421) on a machine's first
        // sign-in, with resync data for ADI; once applied, the same request
        // works.
        if let sim = resyncSim(r1) {
            NovaLog.log("gsa: Apple asked for an anisette resync (hsc 434)")
            headers = try await other { try await gs.resync(sim: sim) }
            r1 = try await post(gs: gs, url: url, body: initBody(headers))
        }
        try check(r1)

        func dataField(_ d: [String: Any], _ k: String) throws -> Data {
            guard let value = Plist.data(d, k) else {
                throw LoginError.other("Apple's answer lacks \(k)")
            }
            return value
        }

        let salt = try dataField(r1, "s")
        let serverPublic = try dataField(r1, "B")
        guard let iterations = Plist.int(r1, "i") else {
            throw LoginError.other("no iteration count")
        }
        guard let c = Plist.optString(r1, "c") else {
            throw LoginError.other("no c")
        }
        let protocolName = Plist.optString(r1, "sp") ?? "s2k"
        guard protocolName == "s2k" || protocolName == "s2k_fo" else {
            throw LoginError.other("Apple asked for an unsupported protocol: \(protocolName)")
        }
        let digest = CryptoHelpers.sha256(Data(password.utf8))
        let pin: Data
        if protocolName == "s2k_fo" {
            pin = Data(digest.map { String(format: "%02x", $0) }.joined().utf8)
        } else {
            pin = digest
        }
        let derived: Data
        do {
            derived = try CryptoMore.pbkdf2SHA256(password: pin, salt: salt,
                                                  iterations: iterations, length: 32)
        } catch {
            throw LoginError.other("\(error)")
        }
        let x = srpXWithoutUser(group: SRPGroup.grandSlam, salt: salt, password: derived)
        let session = try await other {
            try client.process(user: Data(email.utf8), salt: salt,
                               serverPublic: serverPublic, x: x)
        }

        let r2 = try await post(gs: gs, url: url, body: requestBody([
            "M1": session.clientProof,
            "c": c,
            "cpd": headers.cpd(),
            "o": "complete",
            "u": email,
        ]))
        try check(r2)
        guard srpConstantTimeEqual(try dataField(r2, "M2"), session.serverProof) else {
            throw LoginError.other("Apple's server proof did not verify")
        }
        let sealed = try dataField(r2, "spd")
        // Some clients key the session data on S, others on H(S); take
        // whichever opens it.
        var spd: [String: Any]?
        for base in [session.premaster, CryptoHelpers.sha256(session.premaster)] {
            let key = CryptoMore.hmacSHA256(key: base, data: Data("extra data key:".utf8))
            let iv = Data(CryptoMore.hmacSHA256(
                key: base, data: Data("extra data iv:".utf8)).prefix(16))
            if let opened = try? CryptoMore.aesCBC(key: key, iv: iv,
                                                   data: sealed, encrypt: false),
               let plain = try? CryptoHelpers.pkcs7Unpad(opened),
               let parsed = Plist.parse(plain) {
                spd = parsed
                break
            }
        }
        guard let sessionData = spd else {
            throw LoginError.other("cannot decrypt Apple's session data")
        }
        let status = Plist.dict(r2, "Status") ?? [:]
        let au = Plist.optString(status, "au")
        if au == "trustedDeviceSecondaryAuth" {
            NovaLog.log("gsa: Apple asks for a code from the trusted devices")
            return .devices(sessionData, sent: false)
        }
        if au == "secondaryAuth" {
            NovaLog.log("gsa: Apple asks for a code by phone")
            return .phone(sessionData)
        }
        // No second factor set up on the account: nothing more to do;
        // `au=repair` wins over `hsc==409`, even when Apple sends no
        // `noTrustedDevices` and lists no trusted number.
        if au == "repair" {
            NovaLog.log("gsa: no second factor on this Apple ID (repair)")
            return .loggedIn(sessionData)
        }
        if let au = au {
            NovaLog.log("gsa: unknown extra step \(au); continuing")
        }
        if Plist.int(status, "hsc") == 409 {
            NovaLog.log("gsa: Apple sent a code to the trusted devices (hsc 409)")
            return .devices(sessionData, sent: true)
        }
        return .loggedIn(sessionData)
    }

    /// The resync data (base64) of a response whose Status asks for an
    /// anisette resync (hsc 434).
    private static func resyncSim(_ response: [String: Any]) -> String? {
        guard let status = Plist.dict(response, "Status"),
              Plist.int(status, "hsc") == 434 else {
            return nil
        }
        if let value = Plist.optString(status, "X-Apple-I-MD-DATA") {
            return value
        }
        if let value = Plist.data(status, "X-Apple-I-MD-DATA") {
            return value.base64EncodedString()
        }
        return nil
    }

    // MARK: - Second factor

    private enum Way: Equatable {
        case devices
        case phone(id: Int, call: Bool)
    }

    private struct Ways {
        /// (id, how it shows, calls only)
        var numbers: [(id: Int, shown: String, callsOnly: Bool)] = []
        var noDevices = false
    }

    private static func secondFactorHeaders(gs: GrandSlam, spd: [String: Any],
                                            asJSON: Bool) async throws -> [String: String] {
        let anisette = try await other { try await gs.headers() }
        var headers = gs.baseHeaders(asJSON: asJSON)
        for (name, value) in anisette.pairs() {
            headers[name] = value
        }
        let identity = "\(Plist.string(spd, "adsid")):\(Plist.string(spd, "GsIdmsToken"))"
        headers["X-Apple-Identity-Token"] = Data(identity.utf8).base64EncodedString()
        headers["X-Apple-I-MD-RINFO"] = anisette.routingInfo
        return headers
    }

    private static func waysOf(_ reply: [String: Any]) -> Ways {
        var ways = Ways()
        for entry in Plist.array(reply, "trustedPhoneNumbers") {
            guard let id = Plist.int(entry, "id"), id >= 0 else { continue }
            let shown = Plist.optString(entry, "numberWithDialCode") ?? "your trusted number"
            ways.numbers.append((id: id, shown: shown,
                                 callsOnly: Plist.string(entry, "pushMode") == "voice"))
        }
        ways.noDevices = Plist.bool(reply, "noTrustedDevices")
        return ways
    }

    private static func accountWays(gs: GrandSlam,
                                    spd: [String: Any]) async throws -> Ways {
        let result: HTTPResult
        do {
            result = try await gs.http.get(
                url: "https://gsa.apple.com/auth",
                headers: try await secondFactorHeaders(gs: gs, spd: spd, asJSON: true))
        } catch let error as LoginError {
            throw error
        } catch {
            throw LoginError.other("\(error)")
        }
        let reply = JSONDict.parseJSON(result.data)
        let ways = waysOf(reply)
        NovaLog.log("gsa: the account's ways (\(result.status)): \(ways.numbers.count) "
            + "trusted number(s), trusted devices \(ways.noDevices ? "none" : "maybe"), "
            + "type \(Plist.optString(reply, "authenticationType") ?? "?")")
        return ways
    }

    /// Apple's first `serviceErrors` entry of a JSON answer: (code, words).
    private static func serviceError(_ reply: [String: Any]) -> (code: String, words: String)? {
        guard let first = Plist.array(reply, "serviceErrors").first else {
            return nil
        }
        let parts = [Plist.string(first, "title"), Plist.string(first, "message")]
            .filter { !$0.isEmpty }
        return (code: Plist.string(first, "code"), words: parts.joined(separator: ": "))
    }

    /// Asks Apple to send a code `way`: (nil, way) when one is on its way
    /// (or the last one still holds), else (why Apple would not, way). The
    /// devices' request may be turned away (a bare 403) with a code pushed
    /// all the same. A number: PUT /auth/verify/phone, "sms" or "voice" (a
    /// call reads the code out); a 412 names the number Apple has when ours
    /// is not it (its id is not always 1); -22979/-22981 (codes sent
    /// recently) leave the last one valid; a bare 403 or e.g. -28248 is a
    /// refusal.
    private static func sendCode(gs: GrandSlam, spd: [String: Any],
                                 way: Way) async throws -> (why: String?, way: Way) {
        do {
            switch way {
            case .devices:
                let result = try await gs.http.get(
                    url: try gs.url("trustedDeviceSecondaryAuth"),
                    headers: try await secondFactorHeaders(gs: gs, spd: spd, asJSON: false))
                NovaLog.log("gsa: code to the trusted devices requested (\(result.status))")
                return (why: nil, way: way)
            case .phone(let initialID, let call):
                var number = initialID
                let mode = call ? "voice" : "sms"
                for retried in [false, true] {
                    let result = try await gs.http.putJSON(
                        url: "https://gsa.apple.com/auth/verify/phone",
                        headers: try await secondFactorHeaders(gs: gs, spd: spd, asJSON: true),
                        json: ["phoneNumber": ["id": number], "mode": mode])
                    let reply = JSONDict.parseJSON(result.data)
                    let error = serviceError(reply)
                    var line = "gsa: code by \(mode) to number \(number) "
                        + "requested (\(result.status))"
                    if let error = error {
                        line += ": \(error.code) \(error.words)"
                    }
                    NovaLog.log(line)
                    let current = Way.phone(id: number, call: call)
                    if result.ok {
                        return (why: nil, way: current)
                    }
                    if result.status == 412 {
                        let theirs = waysOf(reply).numbers.first?.id
                        if let theirs = theirs, theirs != number, !retried {
                            number = theirs
                            continue
                        }
                        return (why: nil, way: current)
                    }
                    if let error = error,
                       error.code == "-22979" || error.code == "-22981" {
                        return (why: nil, way: current)
                    }
                    if let error = error {
                        return (why: "\(error.code) \(error.words)", way: current)
                    }
                    return (why: "HTTP \(result.status)", way: current)
                }
                return (why: nil, way: .phone(id: number, call: call))
            }
        } catch let error as LoginError {
            throw error
        } catch {
            throw LoginError.other("\(error)")
        }
    }

    /// Whether Apple takes `code` for `way` (false: a wrong code).
    private static func checkCode(gs: GrandSlam, spd: [String: Any],
                                  way: Way, code: String) async throws -> Bool {
        do {
            switch way {
            case .devices:
                var headers = try await secondFactorHeaders(gs: gs, spd: spd, asJSON: false)
                headers["security-code"] = code
                let result = try await gs.http.get(
                    url: try gs.url("validateCode"), headers: headers)
                let reply = Plist.parse(result.data) ?? [:]
                do {
                    try check(reply)
                    return true
                } catch let error as LoginError {
                    if case .other(let what) = error, what.contains("-21669") {
                        return false
                    }
                    throw error
                }
            case .phone(let number, let call):
                let result = try await gs.http.postJSON(
                    url: "https://gsa.apple.com/auth/verify/phone/securitycode",
                    headers: try await secondFactorHeaders(gs: gs, spd: spd, asJSON: true),
                    json: [
                        "securityCode": ["code": code],
                        "phoneNumber": ["id": number],
                        "mode": call ? "voice" : "sms",
                    ])
                if result.ok {
                    return true
                }
                if let error = serviceError(JSONDict.parseJSON(result.data)),
                   error.code != "-21669" {
                    throw LoginError.other(
                        "Apple refused the code: \(error.code) \(error.words)")
                }
                return false
            }
        } catch let error as LoginError {
            throw error
        } catch {
            throw LoginError.other("\(error)")
        }
    }

    private static func prompt(way: Way, ways: Ways, hint: String?) -> CodePrompt {
        func shown(_ number: Int) -> String {
            ways.numbers.first { $0.id == number }?.shown ?? "your trusted number"
        }
        let sent: String
        switch way {
        case .devices:
            sent = "Enter the code Apple sent to your Apple devices."
        case .phone(let number, let call):
            sent = call
                ? "Apple is calling \(shown(number)): enter the code it reads out."
                : "Enter the code Apple texted to \(shown(number))."
        }
        var options: [CodeOption] = []
        for number in ways.numbers {
            if !number.callsOnly {
                options.append(CodeOption(answer: "text:\(number.id)",
                                          label: "Text \(number.shown)"))
            }
            options.append(CodeOption(answer: "call:\(number.id)",
                                      label: "Call \(number.shown)"))
        }
        if !ways.noDevices {
            options.append(CodeOption(answer: "devices",
                                      label: "Send it to my Apple devices"))
        }
        options.append(CodeOption(answer: "again", label: "Send the code again"))
        let message = hint.map { "\($0) \(sent)" } ?? sent
        return CodePrompt(message: message, options: options)
    }

    private enum Answer {
        case code(String)
        case way(Way)
        case again
    }

    private static func answerOf(_ text: String) -> Answer {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: ":", maxSplits: 1,
                                  omittingEmptySubsequences: false)
        if parts.count == 2 {
            let kind = String(parts[0])
            let rest = String(parts[1])
            if (kind == "text" || kind == "call"), !rest.isEmpty,
               rest.allSatisfy({ $0 >= "0" && $0 <= "9" }),
               let id = Int(rest) {
                return .way(.phone(id: id, call: kind == "call"))
            }
        }
        if trimmed == "devices" {
            return .way(.devices)
        }
        if trimmed == "again" {
            return .again
        }
        return .code(String(trimmed.filter { $0 >= "0" && $0 <= "9" }))
    }

    /// The second factor: a code from the trusted devices or a trusted
    /// number, with the other ways on offer. Apple refusing to send the
    /// code the way it asked for, or an account with nowhere to send one
    /// (no trusted number or device), is NoCode at once, so the other
    /// client is tried: Apple may not ask that one for a code.
    private static func secondFactor(gs: GrandSlam, spd: [String: Any],
                                     byPhone: Bool, sent: Bool,
                                     ask: CodeAsk) async throws {
        let ways = try await accountWays(gs: gs, spd: spd)
        if ways.numbers.isEmpty && ways.noDevices {
            throw LoginError.noCode(
                "this Apple ID has no trusted phone number or Apple device")
        }
        var way: Way
        if byPhone {
            // `secondaryAuth` names no number: the first that takes texts
            // (Apple's id 1 when /auth lists none).
            let first = ways.numbers.first { !$0.callsOnly } ?? ways.numbers.first
            if let first = first {
                way = .phone(id: first.id, call: first.callsOnly)
            } else {
                way = .phone(id: 1, call: false)
            }
        } else {
            way = .devices
        }
        var send = !sent
        var chosen = false
        var hint: String?
        for _ in 0..<8 {
            if send {
                let outcome = try await sendCode(gs: gs, spd: spd, way: way)
                way = outcome.way
                if let why = outcome.why {
                    if !chosen {
                        throw LoginError.noCode(why)
                    }
                    hint = "Apple did not send it that way (\(why)): choose another."
                }
                send = false
            }
            let answer = await ask(prompt(way: way, ways: ways, hint: hint))
            hint = nil
            guard let answer = answer else {
                throw LoginError.cancelled
            }
            switch answerOf(answer) {
            case .way(let newWay):
                way = newWay
                send = true
                chosen = true
            case .again:
                send = true
                chosen = true
            case .code(let digits):
                if digits.count == 6 {
                    if try await checkCode(gs: gs, spd: spd, way: way, code: digits) {
                        return
                    }
                    hint = "That code was wrong. Try again."
                } else {
                    hint = "The code has 6 digits."
                }
            }
        }
        throw LoginError.other("too many tries for the verification code")
    }

    // MARK: - App token and full sign-in on one server

    private static func appToken(gs: GrandSlam, account: inout Account) async throws {
        let app = "com.apple.gs.xcode.auth"
        let headers = try await other { try await gs.headers() }
        var checksumInput = Data("apptokens".utf8)
        checksumInput.append(Data(account.adsid.utf8))
        checksumInput.append(Data(app.utf8))
        let checksum = CryptoMore.hmacSHA256(key: account.sessionKey, data: checksumInput)
        let request: [String: Any] = [
            "app": [app],
            "c": account.c,
            "checksum": checksum,
            "cpd": headers.cpd(),
            "o": "apptokens",
            "u": account.adsid,
            "t": account.idmsToken,
        ]
        let reply = try await post(gs: gs,
                                   url: try await other { try gs.url("gsService") },
                                   body: requestBody(request))
        try check(reply)
        guard let sealed = Plist.data(reply, "et") else {
            throw LoginError.other("no encrypted token")
        }
        guard sealed.count >= 35, sealed.prefix(3) == Data("XYZ".utf8) else {
            throw LoginError.other("unknown app token format")
        }
        let opened: Data
        do {
            opened = try CryptoHelpers.aesGCMOpen(
                key: account.sessionKey,
                nonce: Data(sealed.dropFirst(3).prefix(16)),
                sealed: Data(sealed.dropFirst(19)),
                aad: Data(sealed.prefix(3)))
        } catch {
            throw LoginError.other("cannot decrypt the app token")
        }
        guard let token = Plist.parse(opened) else {
            throw LoginError.other("the app token is not a plist")
        }
        guard Plist.int(token, "status-code") == 200 else {
            throw LoginError.other("app token refused")
        }
        guard let entries = Plist.dict(token, "t"),
              let entry = Plist.dict(entries, app) else {
            throw LoginError.other("no xcode token")
        }
        account.xcodeToken = Plist.string(entry, "token")
        account.xcodeExpiryMs = Int64(Plist.int(entry, "expiry") ?? 0)
    }

    /// Full sign-in on one anisette server.
    private static func loginOn(gs: GrandSlam, email: String, password: String,
                                ask: CodeAsk) async throws -> Account {
        var stage = try await srpLogin(gs: gs, email: email, password: password)
        for _ in 0..<2 {
            switch stage {
            case .loggedIn:
                break
            case .devices(let spd, let sent):
                try await secondFactor(gs: gs, spd: spd, byPhone: false,
                                       sent: sent, ask: ask)
                stage = try await srpLogin(gs: gs, email: email, password: password)
            case .phone(let spd):
                try await secondFactor(gs: gs, spd: spd, byPhone: true,
                                       sent: false, ask: ask)
                stage = try await srpLogin(gs: gs, email: email, password: password)
            }
            if case .loggedIn = stage {
                break
            }
        }
        guard case .loggedIn(let spd) = stage else {
            throw LoginError.other("Apple kept asking for a second factor")
        }
        var account = Account(
            email: email,
            adsid: Plist.string(spd, "adsid"),
            idmsToken: Plist.string(spd, "GsIdmsToken"),
            sessionKey: Plist.data(spd, "sk") ?? Data(),
            c: Plist.data(spd, "c") ?? Data(),
            firstName: Plist.string(spd, "fn"),
            lastName: Plist.string(spd, "ln"))
        try await appToken(gs: gs, account: &account)
        return account
    }
}
