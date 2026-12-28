import Foundation
import CryptoKit

struct ClientInfo { var clientInfo: String; var userAgent: String }

struct AnisetteHeaders {
    let machineID: String, otp: String, routingInfo: String, deviceID: String
    var pairs: [(String, String)] { [("X-Mme-Device-Id", deviceID), ("X-Apple-I-MD", otp), ("X-Apple-I-MD-M", machineID)] }
    /// The cpd ("client provided data") dictionary GrandSlam requests carry.
    func cpd() -> [String: Any] {
        var d: [String: Any] = ["bootstrap": "true", "icscrec": "true", "loc": "en_US", "pbe": "false", "prkgen": "true", "svct": "iCloud", "capp": "NovaForge"]
        for (k, v) in pairs { d[k] = v }
        return d
    }
}

enum Claim: String { case currentMac = "current-mac", advertised }

/// Anisette v3: device-identity headers minted by a remote server running Apple's ADI. The server never sees
/// the Apple ID or password. Port of apple/anisette.py.
final class Anisette {
    static let servers = ["https://new.ani.sidestore.io", "https://mac-ani.jkcoxson.com", "https://ani.iloader.app",
                          "https://ani3.stikstore.app", "https://ani.jkcoxson.com", "https://ani2.stikstore.app",
                          "https://win.ani.sidestore.io"]
    static let claims: [Claim] = [.currentMac, .advertised]
    static let akdUserAgent = "akd/1.0 CFNetwork/808.1.4"
    static let currentMacClientInfo = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    static let currentMacUserAgent = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
    static let stockClients = ["<MacBookPro13,2> <macOS;13.1;22C65>", "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>"]

    let server: String
    let info: ClientInfo
    private var keychainID = Crypto.randomBytes(16)
    private var adiPB: Data?

    init(server: String, info: ClientInfo) {
        self.server = server; self.info = info
        if let d = AppState.read(stateName),
           let p = (try? PropertyListSerialization.propertyList(from: d, options: [], format: nil)) as? [String: Any],
           let k = p["keychain_identifier"] as? Data, k.count == 16, let a = p["adi_pb"] as? Data, !a.isEmpty {
            keychainID = k; adiPB = a
        }
    }

    static func isAndroid(_ info: ClientInfo) -> Bool {
        let c = info.clientInfo.trimmingCharacters(in: .whitespaces)
        return stockClients.contains { c.hasPrefix($0) } || c.contains("<Android;")
    }

    /// What `server` advertises (/v3/client_info); Android-library servers are refused by Apple (-80046).
    static func advertised(_ server: String) async throws -> ClientInfo {
        let r: HTTPResponse
        do { r = try await AppleHTTP.send("GET", server + "/v3/client_info", timeout: 30) } catch { throw LoginError.other("\(server): \(error.localizedDescription)") }
        guard r.ok else { throw LoginError.other("\(server): HTTP \(r.status)") }
        let j = r.json
        guard let ci = j["client_info"] as? String, !ci.trimmingCharacters(in: .whitespaces).isEmpty else { throw LoginError.other("\(server): bad client_info") }
        let info = ClientInfo(clientInfo: ci, userAgent: (j["user_agent"] as? String) ?? "")
        if isAndroid(info) { throw LoginError.other("\(server) runs Apple's Android ADI library, which Apple refuses (-80046)") }
        return info
    }

    static func claimInfo(_ claim: Claim, _ adv: ClientInfo) -> ClientInfo {
        switch claim {
        case .advertised:
            let ua = adv.userAgent.trimmingCharacters(in: .whitespaces)
            // "<macOS;" is answered with HTTP 503; the same Mac as "<Mac OS X;" is taken.
            let info = adv.clientInfo.trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "<macOS;", with: "<Mac OS X;")
            return ClientInfo(clientInfo: info, userAgent: ua.isEmpty ? akdUserAgent : ua)
        case .currentMac: return ClientInfo(clientInfo: currentMacClientInfo, userAgent: currentMacUserAgent)
        }
    }

    /// nil when the claim does not fit: only a server naming a Mac can claim another.
    static func forClaim(server: String, adv: ClientInfo, claim: Claim) -> Anisette? {
        if claim == .currentMac && !(adv.clientInfo.contains("<macOS;") || adv.clientInfo.contains("<Mac OS X;")) { return nil }
        return Anisette(server: server, info: claimInfo(claim, adv))
    }

    private var stateName: String {
        let host = server.replacingOccurrences(of: "https://", with: "").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: ":", with: "_")
        let kind = SHA256.hash(data: Data(info.clientInfo.utf8)).map { String(format: "%02x", $0) }.joined().prefix(8)
        return "anisette-\(host)-\(kind).plist"
    }
    private var deviceID: String { UUID(uuid: keychainID.withUnsafeBytes { $0.load(as: uuid_t.self) }).uuidString }
    private var localUser: String { SHA256.hash(data: keychainID).map { String(format: "%02x", $0) }.joined() }

    func forget() { keychainID = Crypto.randomBytes(16); adiPB = nil; AppState.remove(stateName) }

    private func save() {
        var d: [String: Any] = ["keychain_identifier": keychainID]
        if let a = adiPB { d["adi_pb"] = a }
        AppState.write(stateName, PL.xml(d))
    }

    func headers(_ gs: GrandSlam, sim: String? = nil) async throws -> AnisetteHeaders {
        for _ in 0..<3 {
            if adiPB == nil { try await provision(gs) }
            var body: [String: Any] = ["identifier": keychainID.base64EncodedString(), "adi_pb": adiPB!.base64EncodedString()]
            if let sim { body["sim"] = sim; body["device_id"] = deviceID; body["md_lu"] = localUser }
            let reply = try await getHeaders(body)
            if reply["result"] as? String == "Headers" {
                return AnisetteHeaders(machineID: (reply["X-Apple-I-MD-M"] as? String) ?? "", otp: (reply["X-Apple-I-MD"] as? String) ?? "",
                                       routingInfo: (reply["X-Apple-I-MD-RINFO"] as? String) ?? "17106176", deviceID: deviceID)
            }
            let message = (reply["message"] as? String) ?? String(describing: reply)
            Diagnostics.logApple("anisette: \(server) get_headers: \(message)")
            if message.contains("-45061") { forget(); continue }
            throw LoginError.other("anisette server refused: \(message)")
        }
        throw LoginError.other("anisette provisioning kept failing")
    }

    private func getHeaders(_ body: [String: Any]) async throws -> [String: Any] {
        for asked in 1...3 {
            do {
                let r = try await AppleHTTP.send("POST", server + "/v3/get_headers", headers: [("Content-Type", "application/json")],
                                                 body: AppleHTTP.jsonBody(body), timeout: 20)
                if r.status >= 500 && asked < 3 { try await Task.sleep(nanoseconds: 1_000_000_000); continue }
                guard r.ok else { throw LoginError.other("\(server): HTTP \(r.status)") }
                return r.json
            } catch let e as LoginError { throw e } catch { throw LoginError.other("\(server): \(error.localizedDescription)") }
        }
        throw LoginError.other("\(server): no answer")
    }

    /// The server relays Apple's provisioning blobs over a WebSocket.
    private func provision(_ gs: GrandSlam) async throws {
        let start = try gs.url("midStartProvisioning"), finish = try gs.url("midFinishProvisioning")
        guard let url = URL(string: "ws" + server.dropFirst(4) + "/v3/provisioning_session") else { throw LoginError.other("bad anisette URL") }
        let ws = URLSession(configuration: .ephemeral).webSocketTask(with: url)
        ws.resume()
        defer { ws.cancel(with: .goingAway, reason: nil) }
        let extra = [("X-Apple-I-MD-LU", localUser), ("X-Mme-Device-Id", deviceID)]
        while true {
            let watchdog = Task { try? await Task.sleep(nanoseconds: 30_000_000_000); if !Task.isCancelled { ws.cancel(with: .goingAway, reason: nil) } }
            let message: URLSessionWebSocketTask.Message
            do { message = try await ws.receive() } catch { watchdog.cancel(); throw LoginError.other("anisette provisioning: \(error.localizedDescription)") }
            watchdog.cancel()
            guard case .string(let text) = message, let m = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] else {
                throw LoginError.other("anisette provisioning: unexpected message")
            }
            let reply: [String: Any]
            switch m["result"] as? String {
            case "GiveIdentifier": reply = ["identifier": keychainID.base64EncodedString()]
            case "GiveStartProvisioningData":
                let r = try await gs.plistPost(start, ["Header": [String: Any](), "Request": [String: Any]()], extra: extra)
                reply = ["spim": (r["spim"] as? String) ?? ""]
            case "GiveEndProvisioningData":
                let r = try await gs.plistPost(finish, ["Header": [String: Any](), "Request": ["cpim": (m["cpim"] as? String) ?? ""]], extra: extra)
                reply = ["ptm": (r["ptm"] as? String) ?? "", "tk": (r["tk"] as? String) ?? ""]
            case "ProvisioningSuccess":
                adiPB = Data(base64Encoded: (m["adi_pb"] as? String) ?? "")
                save()
                Diagnostics.logApple("anisette: provisioned with \(server)")
                return
            default:
                throw LoginError.other("anisette provisioning failed: \((m["result"] as? String) ?? "?") \((m["message"] as? String) ?? "")")
            }
            let out = String(data: AppleHTTP.jsonBody(reply), encoding: .utf8) ?? "{}"
            try await ws.send(.string(out))
        }
    }
}
