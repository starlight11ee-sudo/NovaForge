import Foundation

enum LoginError: Error, LocalizedError {
    case wrongPassword(String), identityRefused(String), serviceRefused(String), noCode(String)
    case stop(String), cancelled, other(String)

    var errorDescription: String? {
        switch self {
        case .wrongPassword(let w): return "Apple rejected the email or password (\(w)). If they are right, Apple may be limiting sign-ins: wait a while."
        case .identityRefused(let w): return "Apple refused the sign-in identity (\(w))"
        case .serviceRefused(let w): return "Apple's sign-in server refused every client NovaForge can claim to be (\(w)). Try again later."
        case .noCode(let w): return "Apple could not send a verification code (\(w)). Add a trusted phone number at account.apple.com, or wait a while and try again."
        case .stop(let s), .other(let s): return s
        case .cancelled: return "Sign-in cancelled"
        }
    }
}

struct CodePrompt: Equatable {
    var message: String
    var options: [(answer: String, label: String)]
    static func == (a: CodePrompt, b: CodePrompt) -> Bool { a.message == b.message && a.options.map(\.answer) == b.options.map(\.answer) }
}

struct Account {
    var email = "", adsid = "", idmsToken = ""
    var sessionKey = Data(), c = Data()
    var firstName = "", lastName = ""
    var xcodeToken = "", xcodeExpiryMs = 0

    func save() {
        let d: [String: Any] = ["email": email, "adsid": adsid, "GsIdmsToken": idmsToken, "sk": sessionKey, "c": c,
                                "firstName": firstName, "lastName": lastName, "xcodeToken": xcodeToken, "xcodeExpiry": xcodeExpiryMs]
        KeychainStore.save(PL.xml(d), account: "account")
    }
    static func load() -> Account? {
        guard let data = KeychainStore.load(account: "account"), let d = PL.parse(data) else { return nil }
        func s(_ k: String) -> String { (d[k] as? String) ?? "" }
        func b(_ k: String) -> Data { (d[k] as? Data) ?? Data() }
        let a = Account(email: s("email"), adsid: s("adsid"), idmsToken: s("GsIdmsToken"), sessionKey: b("sk"), c: b("c"),
                        firstName: s("firstName"), lastName: s("lastName"), xcodeToken: s("xcodeToken"),
                        xcodeExpiryMs: (d["xcodeExpiry"] as? Int) ?? 0)
        return a.email.isEmpty ? nil : a
    }
    static func delete() { KeychainStore.delete(account: "account") }
    var tokenFresh: Bool { Double(xcodeExpiryMs) > Date().timeIntervalSince1970 * 1000 + 10 * 60 * 1000 }

    /// Identity auto-import: when NovaForge was signed by the Python
    /// app, the signer embeds apple-session.plist in the .app root:
    /// the account dict (same keys saved above), the anisette route
    /// that signed in, and the anisette state files. Importing all
    /// three opens the app already signed in, and the Xcode token
    /// refreshes through the same anisette identity it was minted
    /// with -- no password, no 2FA. The bundled session replaces the
    /// stored one only when it is valid and newer (later Xcode token
    /// expiry, or a different account, or none stored); otherwise
    /// the stored session is kept untouched. If the imported token
    /// later expires and refresh is refused, the normal sign-in
    /// flow takes over -- no fake signed-in state.
    static func importBundledSessionIfNeeded() {
        let candidates = [
            Bundle.main.bundleURL.appendingPathComponent("apple-session.plist"),
            Bundle.main.url(forResource: "apple-session", withExtension: "plist"),
        ].compactMap { $0 }
        guard let bundled = candidates.first(where: {
            FileManager.default.fileExists(atPath: $0.path)
        }), let data = try? Data(contentsOf: bundled),
              let root = PL.parse(data),
              let d = root["account"] as? [String: Any] else { return }
        func s(_ k: String) -> String { (d[k] as? String) ?? "" }
        func b(_ k: String) -> Data { (d[k] as? Data) ?? Data() }
        let incoming = Account(email: s("email"), adsid: s("adsid"), idmsToken: s("GsIdmsToken"),
                               sessionKey: b("sk"), c: b("c"), firstName: s("firstName"),
                               lastName: s("lastName"), xcodeToken: s("xcodeToken"),
                               xcodeExpiryMs: (d["xcodeExpiry"] as? Int) ?? 0)
        guard !incoming.email.isEmpty, !incoming.adsid.isEmpty,
              !incoming.idmsToken.isEmpty, !incoming.sessionKey.isEmpty else {
            Diagnostics.logApple("apple: bundled apple-session.plist is incomplete; keeping the stored session")
            return
        }
        if let stored = Account.load(), stored.email == incoming.email,
           stored.xcodeExpiryMs >= incoming.xcodeExpiryMs { return }
        incoming.save()
        if let server = root["routeServer"] as? String, !server.isEmpty {
            UserDefaults.standard.set(server, forKey: "cs.anisette.server")
            if let claim = root["routeClaim"] as? String, Claim(rawValue: claim) != nil {
                UserDefaults.standard.set(claim, forKey: "cs.anisette.claim")
            }
        }
        if let states = root["anisette"] as? [String: Any] {
            for (name, value) in states {
                guard name.hasPrefix("anisette-"), name.hasSuffix(".plist"),
                      !name.contains("/"), let state = value as? [String: Any],
                      (state["keychain_identifier"] as? Data)?.count == 16,
                      !((state["adi_pb"] as? Data)?.isEmpty ?? true) else { continue }
                AppState.write(name, PL.xml(state))
            }
        }
        Diagnostics.logApple("apple: imported bundled Apple ID session; already signed in")
    }
}

/// GrandSlam (gsa.apple.com): URL bag, SRP-6a sign-in, second factor, Xcode app token.
/// Port of apple/gsa.py. The password only feeds PBKDF2 and the SRP proof; it never leaves the device.
final class GrandSlam {
    static let urlBag = "https://gsa.apple.com/grandslam/GsService2/lookup"
    static let serverList = "https://servers.sidestore.io/servers.json"

    let anisette: Anisette
    var bag: [String: Any] = [:]
    private var recent: (Date, AnisetteHeaders)?

    private init(anisette: Anisette) { self.anisette = anisette }

    static func make(server: String, adv: ClientInfo, claim: Claim) async throws -> GrandSlam {
        guard let a = Anisette.forClaim(server: server, adv: adv, claim: claim) else {
            throw LoginError.other("\(server) cannot sign in as \(claim.rawValue)")
        }
        let gs = GrandSlam(anisette: a)
        do {
            let r = try await AppleHTTP.send("GET", urlBag, headers: gs.baseHeaders(false))
            guard let bag = PL.parse(r.data), let urls = bag["urls"] as? [String: Any] else { throw LoginError.other("URL bag without urls") }
            gs.bag = urls
        } catch let e as LoginError { throw e } catch { throw LoginError.other("gsa.apple.com: \(error.localizedDescription)") }
        return gs
    }

    func baseHeaders(_ asJSON: Bool) -> [(String, String)] {
        let kind = asJSON ? "application/json" : "text/x-xml-plist"
        return [("Content-Type", kind), ("Accept", kind), ("X-Mme-Client-Info", anisette.info.clientInfo),
                ("User-Agent", anisette.info.userAgent), ("X-Xcode-Version", "14.2 (14C18)"),
                ("X-Apple-App-Info", "com.apple.gs.xcode.auth"),
                ("X-Apple-Client-App-Name", "NovaForge"), ("X-Apple-I-Client-Bundle-Id", "com.novaforge.app")]
    }

    func url(_ key: String) throws -> String {
        guard let v = bag[key] as? String else { throw LoginError.other("Apple's URL bag has no \(key)") }
        return v
    }

    func headers() async throws -> AnisetteHeaders { try await anisette.headers(self) }
    func resync(_ sim: String) async throws -> AnisetteHeaders { try await anisette.headers(self, sim: sim) }

    /// Reused for 30 s: a refresh asks for many profiles at once.
    func portalHeaders() async throws -> AnisetteHeaders {
        if let r = recent, Date().timeIntervalSince(r.0) < 30 { return r.1 }
        let h = try await anisette.headers(self)
        recent = (Date(), h)
        return h
    }

    func plistPost(_ url: String, _ body: [String: Any], extra: [(String, String)] = []) async throws -> [String: Any] {
        let headers = baseHeaders(false) + extra
        let data = PL.xml(body)
        var r: HTTPResponse?
        for delay in [2.0, 5.0, nil] as [Double?] {
            let resp: HTTPResponse
            do { resp = try await AppleHTTP.send("POST", url, headers: headers, body: data) } catch { throw Self.gsaFailure(error.localizedDescription) }
            r = resp
            if resp.status == 429, let delay {
                Diagnostics.logApple("gsa: 429 from Apple; asking again in \(Int(delay)) s")
                try await Task.sleep(nanoseconds: UInt64(delay * 1e9)); continue
            }
            break
        }
        guard let resp = r else { throw LoginError.other("no answer") }
        if !resp.ok {
            if let d = PL.parse(resp.data), let inner = d["Response"] as? [String: Any], inner["Status"] != nil {
                Diagnostics.logApple("gsa: HTTP \(resp.status) with a Status")
                return inner
            }
            throw Self.gsaFailure("HTTP \(resp.status) from Apple: \(String(decoding: resp.data.prefix(200), as: UTF8.self))")
        }
        guard let d = PL.parse(resp.data) else {
            throw LoginError.other("Apple answered with something that is not a plist: \(String(decoding: resp.data.prefix(200), as: UTF8.self))")
        }
        return (d["Response"] as? [String: Any]) ?? d
    }

    /// A 503 is Apple refusing the client before it reads the anisette data; a 429 left after the retries is throttling.
    static func gsaFailure(_ text: String) -> LoginError {
        if text.contains("HTTP 503") { return .serviceRefused("HTTP 503") }
        if text.contains("HTTP 429") { return .stop("Apple is limiting sign-ins for this account or network. Wait a while: every attempt can extend the wait.") }
        return .other(text)
    }

    // MARK: status check

    static func check(_ response: [String: Any]) throws {
        let status = response["Status"] as? [String: Any] ?? [:]
        let code = (status["ec"] as? Int) ?? 0
        if code == 0 { return }
        let what = "\(code) \((status["em"] as? String) ?? "")"
        Diagnostics.logApple("gsa: Apple answered \(what)")
        if [-20101, -22406].contains(code) { throw LoginError.wrongPassword(what) }
        // Since 2026-12-25 -20970 is Apple refusing a sign-in that does not name the
        // client app, before the password is read; NovaForge names itself, so if it
        // still comes, retrying identities cannot help -- stop and say so.
        if code == -20970 { throw LoginError.stop("Apple refused the sign-in before checking the password (\(what)). Check the email address for a typo, wait a while, and try again: too many attempts can lock the account.") }
        // -29004/-29003: Apple now refuses most NEW anisette identities outright
        // ("possible environment mismatch") and never accepts a refused one again;
        // the caller forgets it and mints another (see login()).
        if [-80045, -80046, -23782, -22410, -29003, -29004].contains(code) { throw LoginError.identityRefused(what) }
        if code == -20209 { throw LoginError.stop("Apple locked this Apple Account for security reasons (\(what)); unlock it at iforgot.apple.com") }
        throw LoginError.other("Apple error \(what)")
    }

    static func requestBody(_ request: [String: Any]) -> [String: Any] { ["Header": ["Version": "1.0.1"], "Request": request] }
}

// MARK: - SRP sign-in

extension GrandSlam {
    enum Stage {
        case loggedIn([String: Any])
        case devices([String: Any], sent: Bool)
        case phone([String: Any])
    }

    private static func resyncSim(_ r: [String: Any]) -> String? {
        guard let s = r["Status"] as? [String: Any], (s["hsc"] as? Int) == 434 else { return nil }
        if let v = s["X-Apple-I-MD-DATA"] as? String { return v }
        if let d = s["X-Apple-I-MD-DATA"] as? Data { return d.base64EncodedString() }
        return nil
    }

    func srpLogin(email: String, password: String) async throws -> Stage {
        let url = try self.url("gsService")
        var headers = try await self.headers()
        let client = SRPClient()
        func initBody(_ h: AnisetteHeaders) -> [String: Any] {
            GrandSlam.requestBody(["A2k": client.publicKey(), "cpd": h.cpd(), "o": "init", "ps": ["s2k", "s2k_fo"], "u": email])
        }
        var r1 = try await plistPost(url, initBody(headers))
        if let sim = Self.resyncSim(r1) {
            Diagnostics.logApple("gsa: Apple asked for an anisette resync (hsc 434)")
            headers = try await resync(sim)
            r1 = try await plistPost(url, initBody(headers))
        }
        try Self.check(r1)

        func data(_ d: [String: Any], _ k: String) throws -> Data {
            guard let v = d[k] as? Data else { throw LoginError.other("Apple's answer lacks \(k)") }
            return v
        }
        let salt = try data(r1, "s"), bPub = try data(r1, "B")
        guard let iterations = r1["i"] as? Int else { throw LoginError.other("no iteration count") }
        guard let c = r1["c"] as? String else { throw LoginError.other("no c") }
        let proto = (r1["sp"] as? String) ?? "s2k"
        guard proto == "s2k" || proto == "s2k_fo" else { throw LoginError.other("Apple asked for an unsupported protocol: \(proto)") }

        let digest = Crypto.sha256(Data(password.utf8))
        let pin = proto == "s2k_fo" ? Data(digest.map { String(format: "%02x", $0) }.joined().utf8) : digest
        guard let derived = AppleCrypto.pbkdf2SHA256(password: pin, salt: salt, iterations: iterations) else { throw LoginError.other("PBKDF2 failed") }
        let x = SRPClient.xWithoutUser(salt: salt, derived: derived)
        let session: SRPClient.Session
        do { session = try client.process(user: Data(email.utf8), salt: salt, serverPublic: bPub, x: x) }
        catch { throw LoginError.other("SRP: invalid server value") }

        let r2 = try await plistPost(url, GrandSlam.requestBody(["M1": session.clientProof, "c": c, "cpd": headers.cpd(), "o": "complete", "u": email]))
        try Self.check(r2)
        guard Crypto.constantTimeEqual(try data(r2, "M2"), session.serverProof) else { throw LoginError.other("Apple's server proof did not verify") }
        let sealed = try data(r2, "spd")

        // isideload keys the session data on S, pysrp-based clients on H(S): take whichever opens it.
        var spd: [String: Any]?
        for base in [session.premaster, Crypto.sha256(session.premaster)] {
            let key = Crypto.hmacSHA256(key: base, Data("extra data key:".utf8))
            let iv = Data(Crypto.hmacSHA256(key: base, Data("extra data iv:".utf8)).prefix(16))
            if let plain = AppleCrypto.cbcDecrypt(key: key, iv: iv, sealed), let un = AppleCrypto.pkcs7Unpad(plain), let d = PL.parse(un) { spd = d; break }
        }
        guard let spd else { throw LoginError.other("cannot decrypt Apple's session data") }

        let status = r2["Status"] as? [String: Any] ?? [:]
        let au = status["au"] as? String
        if au == "trustedDeviceSecondaryAuth" { Diagnostics.logApple("gsa: Apple asks for a code from the trusted devices"); return .devices(spd, sent: false) }
        if au == "secondaryAuth" { Diagnostics.logApple("gsa: Apple asks for a code by phone"); return .phone(spd) }
        if au == "repair" { Diagnostics.logApple("gsa: no second factor on this Apple ID (repair)"); return .loggedIn(spd) }
        if let au { Diagnostics.logApple("gsa: unknown extra step \(au); continuing") }
        if (status["hsc"] as? Int) == 409 { Diagnostics.logApple("gsa: Apple sent a code to the trusted devices (hsc 409)"); return .devices(spd, sent: true) }
        return .loggedIn(spd)
    }
}

// MARK: - second factor

extension GrandSlam {
    enum Way: Equatable { case devices, phone(id: Int, call: Bool) }
    struct Ways { var numbers: [(id: Int, shown: String, callsOnly: Bool)] = []; var noDevices = false }

    private func secondFactorHeaders(_ spd: [String: Any], json: Bool) async throws -> [(String, String)] {
        let a = try await headers()
        let adsid = (spd["adsid"] as? String) ?? "", token = (spd["GsIdmsToken"] as? String) ?? ""
        return baseHeaders(json) + a.pairs + [("X-Apple-Identity-Token", Data("\(adsid):\(token)".utf8).base64EncodedString()),
                                              ("X-Apple-I-MD-RINFO", a.routingInfo)]
    }

    static func waysOf(_ reply: [String: Any]) -> Ways {
        var w = Ways()
        for n in (reply["trustedPhoneNumbers"] as? [[String: Any]]) ?? [] {
            if let id = n["id"] as? Int, id >= 0 {
                w.numbers.append((id, (n["numberWithDialCode"] as? String) ?? "your trusted number", (n["pushMode"] as? String) == "voice"))
            }
        }
        w.noDevices = (reply["noTrustedDevices"] as? Bool) == true
        return w
    }

    static func serviceError(_ reply: [String: Any]) -> (code: String, words: String)? {
        guard let e = (reply["serviceErrors"] as? [[String: Any]])?.first else { return nil }
        let t = (e["title"] as? String) ?? "", m = (e["message"] as? String) ?? ""
        return ((e["code"] as? String) ?? "", [t, m].filter { !$0.isEmpty }.joined(separator: ": "))
    }

    func accountWays(_ spd: [String: Any]) async throws -> Ways {
        let r: HTTPResponse
        do { r = try await AppleHTTP.send("GET", "https://gsa.apple.com/auth", headers: try await secondFactorHeaders(spd, json: true)) }
        catch let e as LoginError { throw e } catch { throw LoginError.other(error.localizedDescription) }
        let w = Self.waysOf(r.json)
        Diagnostics.logApple("gsa: ways (\(r.status)): \(w.numbers.count) trusted number(s), devices \(w.noDevices ? "none" : "maybe")")
        return w
    }

    /// Asks Apple to send a code: (nil, way) when one is on its way, else (why not, way).
    func sendCode(_ spd: [String: Any], _ way: Way) async throws -> (String?, Way) {
        do {
            switch way {
            case .devices:
                let r = try await AppleHTTP.send("GET", try url("trustedDeviceSecondaryAuth"), headers: try await secondFactorHeaders(spd, json: false))
                Diagnostics.logApple("gsa: code to the trusted devices requested (\(r.status))")
                return (nil, way)
            case .phone(var number, let call):
                let mode = call ? "voice" : "sms"
                for retried in [false, true] {
                    let r = try await AppleHTTP.send("PUT", "https://gsa.apple.com/auth/verify/phone", headers: try await secondFactorHeaders(spd, json: true),
                                                     body: AppleHTTP.jsonBody(["phoneNumber": ["id": number], "mode": mode]))
                    let reply = r.json, error = Self.serviceError(reply)
                    Diagnostics.logApple("gsa: code by \(mode) to number \(number) requested (\(r.status))\(error.map { ": \($0.code) \($0.words)" } ?? "")")
                    let now = Way.phone(id: number, call: call)
                    if r.ok { return (nil, now) }
                    if r.status == 412 {
                        let theirs = Self.waysOf(reply).numbers.first?.id
                        if let theirs, theirs != number, !retried { number = theirs; continue }
                        return (nil, now)
                    }
                    if let error, ["-22979", "-22981"].contains(error.code) { return (nil, now) }
                    return (error.map { "\($0.code) \($0.words)" } ?? "HTTP \(r.status)", now)
                }
                return (nil, way)
            }
        } catch let e as LoginError { throw e } catch { throw LoginError.other(error.localizedDescription) }
    }

    /// Whether Apple takes `code` for `way` (false: a wrong code).
    func checkCode(_ spd: [String: Any], _ way: Way, _ code: String) async throws -> Bool {
        do {
            switch way {
            case .devices:
                var h = try await secondFactorHeaders(spd, json: false)
                h.append(("security-code", code))
                let r = try await AppleHTTP.send("GET", try url("validateCode"), headers: h)
                do { try Self.check(PL.parse(r.data) ?? [:]); return true }
                catch LoginError.other(let m) where m.contains("-21669") { return false }
            case .phone(let number, let call):
                let r = try await AppleHTTP.send("POST", "https://gsa.apple.com/auth/verify/phone/securitycode",
                                                 headers: try await secondFactorHeaders(spd, json: true),
                                                 body: AppleHTTP.jsonBody(["securityCode": ["code": code], "phoneNumber": ["id": number], "mode": call ? "voice" : "sms"]))
                if r.ok { return true }
                if let e = Self.serviceError(r.json), e.code != "-21669" { throw LoginError.other("Apple refused the code: \(e.code) \(e.words)") }
                return false
            }
        } catch let e as LoginError { throw e } catch { throw LoginError.other(error.localizedDescription) }
    }

    static func prompt(_ way: Way, _ ways: Ways, hint: String?) -> CodePrompt {
        func shown(_ n: Int) -> String { ways.numbers.first { $0.id == n }?.shown ?? "your trusted number" }
        let sent: String
        switch way {
        case .devices: sent = "Enter the code Apple sent to your Apple devices."
        case .phone(let n, let call): sent = call ? "Apple is calling \(shown(n)): enter the code it reads out." : "Enter the code Apple texted to \(shown(n))."
        }
        var options: [(answer: String, label: String)] = []
        for n in ways.numbers {
            if !n.callsOnly { options.append(("text:\(n.id)", "Text \(n.shown)")) }
            options.append(("call:\(n.id)", "Call \(n.shown)"))
        }
        if !ways.noDevices { options.append(("devices", "Send it to my Apple devices")) }
        options.append(("again", "Send the code again"))
        return CodePrompt(message: hint.map { "\($0) \(sent)" } ?? sent, options: options)
    }

    enum Answer { case code(String), way(Way), again }
    static func answerOf(_ text: String) -> Answer {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = t.split(separator: ":", maxSplits: 1).map(String.init)
        if parts.count == 2, ["text", "call"].contains(parts[0]), let n = Int(parts[1]) { return .way(.phone(id: n, call: parts[0] == "call")) }
        if t == "devices" { return .way(.devices) }
        if t == "again" { return .again }
        return .code(String(t.filter { $0.isASCII && $0.isNumber }))
    }

    func secondFactor(_ spd: [String: Any], byPhone: Bool, sent: Bool, ask: (CodePrompt) async -> String?) async throws {
        let ways = try await accountWays(spd)
        if ways.numbers.isEmpty && ways.noDevices { throw LoginError.noCode("this Apple ID has no trusted phone number or Apple device") }
        var way: Way = .devices
        if byPhone {
            let first = ways.numbers.first { !$0.callsOnly } ?? ways.numbers.first
            way = first.map { .phone(id: $0.id, call: $0.callsOnly) } ?? .phone(id: 1, call: false)
        }
        var send = !sent, chosen = false
        var hint: String?
        for _ in 0..<8 {
            if send {
                let (why, w) = try await sendCode(spd, way)
                way = w
                if let why {
                    if !chosen { throw LoginError.noCode(why) }
                    hint = "Apple did not send it that way (\(why)): choose another."
                }
                send = false
            }
            guard let answer = await ask(Self.prompt(way, ways, hint: hint)) else { throw LoginError.cancelled }
            hint = nil
            switch Self.answerOf(answer) {
            case .way(let w): way = w; send = true; chosen = true
            case .again: send = true; chosen = true
            case .code(let digits):
                if digits.count == 6 {
                    if try await checkCode(spd, way, digits) { return }
                    hint = "That code was wrong. Try again."
                } else { hint = "The code has 6 digits." }
            }
        }
        throw LoginError.other("too many tries for the verification code")
    }
}

// MARK: - app token and the whole sign-in

extension GrandSlam {
    func appToken(_ account: inout Account) async throws {
        let app = "com.apple.gs.xcode.auth"
        let h = try await headers()
        let checksum = Crypto.hmacSHA256(key: account.sessionKey, Data("apptokens".utf8) + Data(account.adsid.utf8) + Data(app.utf8))
        let request: [String: Any] = ["app": [app], "c": account.c, "checksum": checksum, "cpd": h.cpd(), "o": "apptokens",
                                      "u": account.adsid, "t": account.idmsToken]
        let reply = try await plistPost(try url("gsService"), GrandSlam.requestBody(request))
        try Self.check(reply)
        guard let sealed = reply["et"] as? Data else { throw LoginError.other("no encrypted token") }
        guard sealed.count >= 35, sealed.prefix(3) == Data("XYZ".utf8) else { throw LoginError.other("unknown app token format") }
        let nonce = sealed[sealed.startIndex + 3 ..< sealed.startIndex + 19], body = sealed[(sealed.startIndex + 19)...]
        guard let opened = AppleCrypto.gcmOpen(key: account.sessionKey, nonce: Data(nonce), sealed: Data(body), aad: Data(sealed.prefix(3))) else {
            throw LoginError.other("cannot decrypt the app token")
        }
        guard let token = PL.parse(opened) else { throw LoginError.other("the app token is not a plist") }
        guard (token["status-code"] as? Int) == 200 else { throw LoginError.other("app token refused: \(token)") }
        guard let entry = (token["t"] as? [String: Any])?[app] as? [String: Any] else { throw LoginError.other("no xcode token") }
        account.xcodeToken = (entry["token"] as? String) ?? ""
        account.xcodeExpiryMs = (entry["expiry"] as? Int) ?? 0
    }

    func loginOn(email: String, password: String, ask: (CodePrompt) async -> String?) async throws -> Account {
        var stage = try await srpLogin(email: email, password: password)
        for _ in 0..<2 {
            switch stage {
            case .loggedIn: break
            case .devices(let spd, let sent): try await secondFactor(spd, byPhone: false, sent: sent, ask: ask)
            case .phone(let spd): try await secondFactor(spd, byPhone: true, sent: false, ask: ask)
            }
            if case .loggedIn = stage { break }
            stage = try await srpLogin(email: email, password: password)
        }
        guard case .loggedIn(let spd) = stage else { throw LoginError.other("Apple kept asking for a second factor") }
        func s(_ k: String) -> String { (spd[k] as? String) ?? "" }
        var account = Account(email: email, adsid: s("adsid"), idmsToken: s("GsIdmsToken"), sessionKey: (spd["sk"] as? Data) ?? Data(),
                              c: (spd["c"] as? Data) ?? Data(), firstName: s("fn"), lastName: s("ln"))
        try await appToken(&account)
        return account
    }

    // MARK: choosing a server and claim

    private static func savedRoute() -> (String, Claim)? {
        let d = UserDefaults.standard
        guard let server = d.string(forKey: "cs.anisette.server"), !server.isEmpty else { return nil }
        return (server, Claim(rawValue: d.string(forKey: "cs.anisette.claim") ?? "") ?? .advertised)
    }
    private static func saveRoute(_ server: String, _ claim: Claim) {
        UserDefaults.standard.set(server, forKey: "cs.anisette.server"); UserDefaults.standard.set(claim.rawValue, forKey: "cs.anisette.claim")
    }

    private static func candidateServers() async -> [String] {
        var out = savedRoute().map { [$0.0] } ?? []
        out += Anisette.servers.filter { !out.contains($0) }
        if let r = try? await AppleHTTP.send("GET", serverList, timeout: 10), r.ok,
           let listed = r.json["servers"] as? [[String: Any]] {
            for s in listed {
                if let kind = s["kind"] as? Int, [1, 2].contains(kind), let a = s["address"] as? String {
                    let addr = a.hasSuffix("/") ? String(a.dropLast()) : a
                    if addr.hasPrefix("https://"), !out.contains(addr) { out.append(addr) }
                }
            }
        }
        return out
    }

    /// Signs in through candidate servers and claims until one works. Since
    /// 2026-12-20 Apple refuses most NEW anisette identities with -29004
    /// ("possible environment mismatch", roughly 11 in 12 by 2026-12-26) and
    /// never accepts a refused identity again, so a refused identity is
    /// forgotten and a fresh one minted, up to 20 identities per server on up
    /// to three servers (the route that signed in last goes first). The
    /// identity Apple accepts is kept and reused. Wrong password, a locked
    /// account and throttling stop at once: more attempts with the same
    /// password risk a lock. A refusal after the second factor (at the app
    /// token) retries the whole sign-in, so the code may be asked again.
    static func login(email rawEmail: String, password: String, ask: @escaping (CodePrompt) async -> String?,
                      status: @escaping (String) -> Void) async throws -> (GrandSlam, Account) {
        let email = rawEmail.trimmingCharacters(in: .whitespaces).lowercased()
        var last: LoginError = .other("no anisette server answered")
        var refused: [Claim] = [], noCode: [Claim] = []
        var attempts = 0, serversTried = 0
        let route = savedRoute()
        for server in await candidateServers() {
            if serversTried >= 3 { break }
            let adv: ClientInfo
            do { adv = try await Anisette.advertised(server) } catch { Diagnostics.logApple("gsa: \(error.localizedDescription)"); last = .other(error.localizedDescription); continue }
            serversTried += 1
            var claims = Anisette.claims
            if let route, route.0 == server { claims.removeAll { $0 == route.1 }; claims.insert(route.1, at: 0) }
            var identityRefusals = 0
            claimLoop: for claim in claims {
                if refused.filter({ $0 == claim }).count >= 2 || noCode.contains(claim) { continue }
                let gs: GrandSlam
                do { gs = try await GrandSlam.make(server: server, adv: adv, claim: claim) } catch { Diagnostics.logApple("gsa: \(error.localizedDescription)"); continue }
                while true {
                    if Task.isCancelled { throw LoginError.cancelled }
                    attempts += 1
                    status(attempts == 1 ? "Signing in to Apple" : "Signing in to Apple (attempt \(attempts))")
                    Diagnostics.logApple("gsa: trying \(server) as \(claim.rawValue) (\(gs.anisette.info.clientInfo))")
                    do {
                        let account = try await gs.loginOn(email: email, password: password, ask: ask)
                        saveRoute(server, claim)
                        return (gs, account)
                    } catch let e as LoginError {
                        Diagnostics.logApple("gsa: \(server) as \(claim.rawValue): \(e.localizedDescription)")
                        switch e {
                        case .wrongPassword, .stop, .cancelled: throw e
                        case .serviceRefused: refused.append(claim); last = e
                        case .noCode: noCode.append(claim); last = e
                        case .other: last = e
                        case .identityRefused:
                            gs.anisette.forget(); last = e
                            identityRefusals += 1
                            if identityRefusals >= 20 {
                                Diagnostics.logApple("gsa: \(server) refused 20 identities; next server")
                                break claimLoop
                            }
                            status("Apple refused that sign-in identity; trying a new one (attempt \(attempts + 1))")
                            continue
                        }
                        break
                    }
                }
            }
        }
        throw last
    }

    /// Reuses the saved session: refreshes the Xcode token without a password, through the route that signed in.
    static func resume() async throws -> (GrandSlam, Account) {
        guard var account = Account.load() else { throw LoginError.other("not signed in") }
        let route: (String, Claim) = savedRoute() ?? (Anisette.servers[0], Claim.advertised)
        let adv = try await Anisette.advertised(route.0)
        let gs = try await GrandSlam.make(server: route.0, adv: adv, claim: route.1)
        if !account.tokenFresh {
            do { try await gs.appToken(&account) } catch LoginError.identityRefused(let w) {
                // The saved identity is one Apple now refuses; it will never be
                // accepted again. Forget it and send the user to a fresh sign-in,
                // which mints new identities until one is accepted.
                gs.anisette.forget()
                throw LoginError.other("Apple refused the saved sign-in identity (\(w)). Sign in again: NovaForge will try new identities automatically.")
            }
            account.save()
        }
        return (gs, account)
    }
}
