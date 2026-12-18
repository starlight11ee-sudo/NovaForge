import Foundation

/// Anisette v3: device-identity headers minted by a remote server that runs
/// Apple's ADI. The server never sees the Apple ID or password: it gets a
/// random keychain identifier and relays Apple's provisioning blobs.
///
/// What Apple accepts changed in late 2026: servers on Apple's Android ADI
/// library lead to -80046 at the token request, so only macOS- and
/// Windows-library servers are used; the old Mac the macOS-library servers
/// name is refused for some accounts, so sign-in reports a current Mac
/// first. An identity is provisioned under the client info it signs in
/// with, so each (server, client info) pair keeps its own identity.

public struct AnisetteInfo {
    public var clientInfo: String
    public var userAgent: String

    public init(clientInfo: String, userAgent: String) {
        self.clientInfo = clientInfo
        self.userAgent = userAgent
    }
}

/// Which client GrandSlam is told it is talking to: a current Mac, or
/// exactly what the server advertises. Apple's front end has answered one
/// or another with HTTP 503 at different times, so sign-in rotates them.
public enum AnisetteClaim: String {
    case currentMac = "current-mac"
    case advertised = "advertised"

    public static let all: [AnisetteClaim] = [.currentMac, .advertised]
}

public struct AnisetteError: Error, CustomStringConvertible {
    public let message: String

    public init(_ message: String) {
        self.message = message
    }

    public var description: String { message }
}

public struct AnisetteHeaders {
    public var machineID: String
    public var otp: String
    public var routingInfo: String
    public var deviceID: String

    public init(machineID: String, otp: String, routingInfo: String, deviceID: String) {
        self.machineID = machineID
        self.otp = otp
        self.routingInfo = routingInfo
        self.deviceID = deviceID
    }

    public func pairs() -> [String: String] {
        [
            "X-Mme-Device-Id": deviceID,
            "X-Apple-I-MD": otp,
            "X-Apple-I-MD-M": machineID,
        ]
    }

    /// The cpd ("client provided data") dictionary GrandSlam requests carry.
    public func cpd() -> [String: Any] {
        var d: [String: Any] = [
            "bootstrap": "true",
            "icscrec": "true",
            "loc": "en_US",
            "pbe": "false",
            "prkgen": "true",
            "svct": "iCloud",
        ]
        for (name, value) in pairs() {
            d[name] = value
        }
        return d
    }
}

public enum Anisette {
    /// macOS-library servers first, then the Windows-library ones.
    public static let servers: [String] = [
        "https://new.ani.sidestore.io",
        "https://mac-ani.jkcoxson.com",
        "https://ani.iloader.app",
        "https://ani3.stikstore.app",
        "https://ani.jkcoxson.com",
        "https://ani2.stikstore.app",
        "https://win.ani.sidestore.io",
    ]

    public static let akdUserAgent = "akd/1.0 CFNetwork/808.1.4"
    // "Mac OS X", not "macOS": Apple has answered a client info with
    // `<macOS;` with HTTP 503, while the same Mac as `<Mac OS X;26.6;...>`
    // is taken.
    public static let currentMacClientInfo =
        "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    public static let currentMacUserAgent = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
    /// Stock client infos of anisette-v3-server/omnisette: every public
    /// server that still hands them out runs Apple's Android library.
    public static let stockClients: [String] = [
        "<MacBookPro13,2> <macOS;13.1;22C65>",
        "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>",
    ]

    /// The server chosen in settings, if any: sign-in then uses only it.
    public static func chosen(settings: NovaForgeSettings) -> String? {
        var url = settings.anisette.trimmingCharacters(in: .whitespacesAndNewlines)
        while url.hasSuffix("/") {
            url.removeLast()
        }
        if url.hasPrefix("https://") || url.hasPrefix("http://") {
            return url
        }
        return nil
    }

    /// The servers the user added (with one chosen before that list existed).
    public static func added(settings: NovaForgeSettings) -> [String] {
        var out = settings.anisetteServers
        if let chosenServer = chosen(settings: settings),
           !servers.contains(chosenServer), !out.contains(chosenServer) {
            out.append(chosenServer)
        }
        return out
    }

    public static func isAndroidADI(_ info: AnisetteInfo) -> Bool {
        let client = info.clientInfo.trimmingCharacters(in: .whitespacesAndNewlines)
        if client.contains("<Android;") { return true }
        return stockClients.contains { client.hasPrefix($0) }
    }

    /// The macOS version a client info names, as (major, minor), or nil.
    public static func macVersion(_ client: String) -> (Int, Int)? {
        for marker in ["<macOS;", "<Mac OS X;"] {
            guard let range = client.range(of: marker) else { continue }
            let rest = String(client[range.upperBound...])
            let head = rest.replacingOccurrences(of: ">", with: ";")
                .components(separatedBy: ";").first ?? ""
            let parts = head.trimmingCharacters(in: .whitespaces)
                .components(separatedBy: ".")
            guard let first = parts.first, let major = Int(first) else {
                return nil
            }
            var minor = 0
            if parts.count > 1, let value = Int(parts[1]),
               parts[1].allSatisfy({ $0 >= "0" && $0 <= "9" }) {
                minor = value
            }
            return (major, minor)
        }
        return nil
    }

    public static func claimInfo(claim: AnisetteClaim, advertised: AnisetteInfo) -> AnisetteInfo {
        if claim == .advertised {
            let userAgent = advertised.userAgent.trimmingCharacters(in: .whitespacesAndNewlines)
            return AnisetteInfo(
                clientInfo: advertised.clientInfo.trimmingCharacters(in: .whitespacesAndNewlines),
                userAgent: userAgent.isEmpty ? akdUserAgent : userAgent)
        }
        return AnisetteInfo(clientInfo: currentMacClientInfo, userAgent: currentMacUserAgent)
    }

    /// What `server` advertises (/v3/client_info). Servers on Apple's
    /// Android library are refused: Apple turns down their token (-80046).
    public static func advertised(http: HTTPClient, server: String) async throws -> AnisetteInfo {
        let result: HTTPResult
        do {
            result = try await http.get(url: server + "/v3/client_info")
        } catch {
            throw AnisetteError("\(server): \(error)")
        }
        guard result.ok else {
            throw AnisetteError("\(server): HTTP \(result.status)")
        }
        let reply = JSONDict.parseJSON(result.data)
        guard let clientInfo = Plist.optString(reply, "client_info") else {
            throw AnisetteError("\(server): bad client_info")
        }
        let info = AnisetteInfo(clientInfo: clientInfo,
                                userAgent: Plist.string(reply, "user_agent"))
        if isAndroidADI(info)
            || info.clientInfo.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            throw AnisetteError(
                "\(server) runs Apple's Android ADI library, which Apple refuses (-80046)")
        }
        return info
    }
}

/// One provisioned anisette identity for a (server, client info) pair.
public final class AnisetteClient {
    public let server: String
    public let info: AnisetteInfo
    private var keychainID: Data
    private var adiPB: Data?

    /// Nil when the claim does not fit: only a server naming a Mac can
    /// claim another.
    public init?(server: String, advertised: AnisetteInfo, claim: AnisetteClaim) {
        if claim == .currentMac && Anisette.macVersion(advertised.clientInfo) == nil {
            return nil
        }
        self.server = server
        self.info = Anisette.claimInfo(claim: claim, advertised: advertised)
        self.keychainID = CryptoMore.randomData(count: 16)
        self.adiPB = nil
        let path = Self.stateFile(server: server, info: info)
        if let data = try? Data(contentsOf: path),
           let stored = Plist.parse(data),
           let keychain = Plist.data(stored, "keychain_identifier"), keychain.count == 16,
           let adi = Plist.data(stored, "adi_pb"), !adi.isEmpty {
            keychainID = keychain
            adiPB = adi
        }
    }

    private static func stateFile(server: String, info: AnisetteInfo) -> URL {
        var host = server
        if host.hasPrefix("https://") {
            host = String(host.dropFirst("https://".count))
        }
        host = host.replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: ":", with: "_")
        let kind = String(Self.hex(CryptoHelpers.sha256(Data(info.clientInfo.utf8))).prefix(8))
        return NovaForgePaths.file("anisette-\(host)-\(kind).plist")
    }

    private func statePath() -> URL {
        Self.stateFile(server: server, info: info)
    }

    private static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    public func deviceID() -> String {
        let bytes = [UInt8](keychainID)
        guard bytes.count == 16 else {
            return UUID().uuidString.lowercased()
        }
        let uuid = UUID(uuid: (bytes[0], bytes[1], bytes[2], bytes[3],
                               bytes[4], bytes[5], bytes[6], bytes[7],
                               bytes[8], bytes[9], bytes[10], bytes[11],
                               bytes[12], bytes[13], bytes[14], bytes[15]))
        return uuid.uuidString.lowercased()
    }

    public func localUser() -> String {
        Self.hex(CryptoHelpers.sha256(keychainID))
    }

    public func forget() {
        keychainID = CryptoMore.randomData(count: 16)
        adiPB = nil
        try? FileManager.default.removeItem(at: statePath())
    }

    private func save() {
        var stored: [String: Any] = ["keychain_identifier": keychainID]
        if let adiPB = adiPB {
            stored["adi_pb"] = adiPB
        }
        try? NovaForgePaths.writePrivate(Plist.serialize(stored), to: statePath())
    }

    /// Fresh headers, provisioning first when needed. With `sim`, the
    /// server first applies the resync data GrandSlam sent with an hsc 434.
    public func headers(http: HTTPClient, gs: GrandSlam,
                        sim: String? = nil) async throws -> AnisetteHeaders {
        for _ in 0..<3 {
            if adiPB == nil {
                try await provision(gs: gs)
            }
            guard let adi = adiPB else {
                throw AnisetteError("anisette provisioning kept failing")
            }
            var body: [String: Any] = [
                "identifier": keychainID.base64EncodedString(),
                "adi_pb": adi.base64EncodedString(),
            ]
            if let sim = sim {
                body["sim"] = sim
                body["device_id"] = deviceID()
                body["md_lu"] = localUser()
            }
            let reply = try await getHeaders(http: http, body: body)
            if Plist.string(reply, "result") == "Headers" {
                let routing = Plist.string(reply, "X-Apple-I-MD-RINFO")
                return AnisetteHeaders(
                    machineID: Plist.string(reply, "X-Apple-I-MD-M"),
                    otp: Plist.string(reply, "X-Apple-I-MD"),
                    routingInfo: routing.isEmpty ? "17106176" : routing,
                    deviceID: deviceID())
            }
            var message = Plist.string(reply, "message")
            if message.isEmpty {
                if let data = try? JSONSerialization.data(withJSONObject: reply),
                   let text = String(data: data, encoding: .utf8) {
                    message = text
                } else {
                    message = "{}"
                }
            }
            NovaLog.log("anisette: \(server) get_headers: \(message)")
            if message.contains("-45061") {
                forget()
                continue
            }
            throw AnisetteError("anisette server refused: \(message)")
        }
        throw AnisetteError("anisette provisioning kept failing")
    }

    /// POST /v3/get_headers; a 5xx is asked again twice (servers have
    /// answered one request in three with 502 at times).
    private func getHeaders(http: HTTPClient,
                            body: [String: Any]) async throws -> [String: Any] {
        for asked in 1...3 {
            let result: HTTPResult
            do {
                result = try await http.postJSON(url: server + "/v3/get_headers", json: body)
            } catch {
                throw AnisetteError("\(server): \(error)")
            }
            if result.status >= 500 && asked < 3 {
                NovaLog.log("anisette: \(server) answered \(result.status); asking again")
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                continue
            }
            guard result.ok else {
                throw AnisetteError("\(server): HTTP \(result.status)")
            }
            return JSONDict.parseJSON(result.data)
        }
        throw AnisetteError("\(server): no answer")
    }

    private func provision(gs: GrandSlam) async throws {
        let start = try gs.url("midStartProvisioning")
        let finish = try gs.url("midFinishProvisioning")
        // https -> wss; a custom server on the local network may be http -> ws.
        let socketURL = "ws" + String(server.dropFirst("http".count)) + "/v3/provisioning_session"
        guard let url = URL(string: socketURL) else {
            throw AnisetteError("anisette provisioning socket: bad URL \(socketURL)")
        }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 30
        // For a WebSocket task this is a total-lifetime cap from task
        // creation, not a per-message timeout, and the loop below makes
        // two Apple plist round-trips (with possible 429 retries) inside
        // it. 300 s is only a hung-server backstop.
        config.timeoutIntervalForResource = 300
        let session = URLSession(configuration: config)
        let task = session.webSocketTask(with: url)
        task.resume()
        defer {
            task.cancel(with: .goingAway, reason: nil)
            session.invalidateAndCancel()
        }
        let extra: [String: String] = [
            "X-Apple-I-MD-LU": localUser(),
            "X-Mme-Device-Id": deviceID(),
        ]
        while true {
            let text: String
            do {
                let message = try await task.receive()
                switch message {
                case .string(let value):
                    text = value
                case .data(let data):
                    text = String(decoding: data, as: UTF8.self)
                @unknown default:
                    text = ""
                }
            } catch {
                throw AnisetteError("anisette provisioning: \(error.localizedDescription)")
            }
            let message = JSONDict.parseJSON(Data(text.utf8))
            let result = Plist.string(message, "result")
            let reply: [String: Any]
            switch result {
            case "GiveIdentifier":
                reply = ["identifier": keychainID.base64EncodedString()]
            case "GiveStartProvisioningData":
                let answer = try await gs.plistPost(
                    url: start,
                    body: ["Header": [String: Any](), "Request": [String: Any]()],
                    extra: extra)
                reply = ["spim": Plist.string(answer, "spim")]
            case "GiveEndProvisioningData":
                let answer = try await gs.plistPost(
                    url: finish,
                    body: ["Header": [String: Any](),
                           "Request": ["cpim": Plist.string(message, "cpim")]],
                    extra: extra)
                reply = ["ptm": Plist.string(answer, "ptm"),
                         "tk": Plist.string(answer, "tk")]
            case "ProvisioningSuccess":
                adiPB = Data(base64Encoded: Plist.string(message, "adi_pb")) ?? Data()
                save()
                NovaLog.log("anisette: provisioned with \(server)")
                return
            default:
                throw AnisetteError(
                    "anisette provisioning failed: \(result) \(Plist.string(message, "message"))")
            }
            guard let data = try? JSONSerialization.data(withJSONObject: reply),
                  let payload = String(data: data, encoding: .utf8) else {
                throw AnisetteError("anisette provisioning: cannot encode reply")
            }
            do {
                try await task.send(.string(payload))
            } catch {
                throw AnisetteError("anisette provisioning: \(error.localizedDescription)")
            }
        }
    }
}
