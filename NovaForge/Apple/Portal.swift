import Foundation

struct PortalError: Error, LocalizedError {
    let message: String; var code = 0
    var errorDescription: String? { code == 0 ? message : "\(message) (Apple code \(code))" }
}

struct Team { let id: String, name: String, kind: String, free: Bool }

struct AppId {
    let id: String, identifier: String, name: String
    let features: [String: Any]
    let expires: Int      // unix seconds; 0 when Apple gives none (paid teams)
}

struct DevCert { let der: Data; let serial: String; var machineID: String }

/// Developer services (developerservices2.apple.com, protocol QH65B2). Port of apple/portal.py.
final class Portal {
    static let machineName = "NovaForge"
    static let certsFull = 7460
    static let freeAppIDs = 10

    let gs: GrandSlam
    let account: Account
    init(gs: GrandSlam, account: Account) { self.gs = gs; self.account = account }

    private static func str(_ d: [String: Any], _ k: String) -> String { (d[k] as? String) ?? "" }
    private static func list(_ d: [String: Any], _ k: String) -> [[String: Any]] { (d[k] as? [[String: Any]]) ?? [] }

    static func cleanName(_ name: String) -> String {
        let cleaned = String(name.map { ($0.isASCII && ($0.isLetter || $0.isNumber)) || $0 == " " ? $0 : " " })
        let trimmed = cleaned.split(separator: " ").joined(separator: " ")
        return trimmed.isEmpty ? "NovaForge App" : String(trimmed.prefix(60))
    }

    static func toAppId(_ d: [String: Any]) -> AppId {
        AppId(id: str(d, "appIdId"), identifier: str(d, "identifier"), name: str(d, "name"),
              features: (d["features"] as? [String: Any]) ?? [:],
              expires: Int((d["expirationDate"] as? Date)?.timeIntervalSince1970 ?? 0))
    }

    private func headers() async throws -> [(String, String)] {
        let a: AnisetteHeaders
        do { a = try await gs.portalHeaders() } catch { throw PortalError(message: error.localizedDescription) }
        return gs.baseHeaders(false) + a.pairs + [("X-Apple-GS-Token", account.xcodeToken), ("X-Apple-I-Identity-Id", account.adsid)]
    }

    @discardableResult
    func call(_ endpoint: String, team: String? = nil, _ extra: [String: Any] = [:]) async throws -> [String: Any] {
        let platform = endpoint == "listTeams" ? "" : "ios/"
        let url = "https://developerservices2.apple.com/services/QH65B2/\(platform)\(endpoint).action?clientId=XABBG36SBA"
        var body = extra
        body["clientId"] = "XABBG36SBA"; body["protocolVersion"] = "QH65B2"
        body["requestId"] = UUID().uuidString; body["userLocale"] = ["en_US"]
        if let team { body["teamId"] = team }
        let r: HTTPResponse
        do { r = try await AppleHTTP.send("POST", url, headers: try await headers(), body: PL.xml(body)) }
        catch let e as PortalError { throw e } catch { throw PortalError(message: "developer services: \(error.localizedDescription)") }
        guard let reply = PL.parse(r.data) else {
            throw PortalError(message: "developer services answered HTTP \(r.status): \(String(decoding: r.data.prefix(160), as: UTF8.self))")
        }
        if let code = reply["resultCode"] as? Int, code != 0 {
            var message = Self.str(reply, "userString"); if message.isEmpty { message = Self.str(reply, "resultString") }
            if message.isEmpty { message = "refused" }
            Diagnostics.logApple("portal: \(endpoint) -> \(code) \(message)")
            throw PortalError(message: message, code: code)
        }
        return reply
    }

    // MARK: teams, devices

    func teams() async throws -> [Team] {
        let r = try await call("listTeams")
        return Self.list(r, "teams").map { t in
            let kind = Self.str(t, "type")
            let names = Self.list(t, "memberships").map { Self.str($0, "name").lowercased() }
            let free = !(kind == "Company/Organization" || kind == "In-House") && (names.isEmpty || (names.count == 1 && names[0].contains("free")))
            return Team(id: Self.str(t, "teamId"), name: Self.str(t, "name"), kind: kind, free: free)
        }
    }

    func ensureDevice(team: String, udid: String, name: String) async throws {
        func norm(_ u: String) -> String { u.replacingOccurrences(of: "-", with: "").lowercased() }
        let listed = Self.list(try await call("listDevices", team: team), "devices")
        if listed.contains(where: { norm(Self.str($0, "deviceNumber")) == norm(udid) }) { return }
        try await call("addDevice", team: team, ["deviceNumber": udid, "name": name])
    }

    // MARK: certificates

    func certificates(team: String) async throws -> [[String: Any]] {
        Self.list(try await call("listAllDevelopmentCerts", team: team), "certificates")
    }

    func revoke(team: String, serial: String) async throws { try await call("revokeDevelopmentCert", team: team, ["serialNumber": serial]) }

    private static func listed(_ c: [String: Any], _ content: Data) -> DevCert {
        var serial = str(c, "serialNumber"); if serial.isEmpty { serial = str(c, "serialNum") }
        return DevCert(der: content, serial: serial, machineID: str(c, "machineId"))
    }

    /// Our development certificate, reused while Apple still lists it; a new one otherwise. When the team has no
    /// room (7460) nothing is revoked here: that certificate may be another tool's, and revoking it stops its apps.
    func certificate(team: String) async throws -> DevCert {
        let key = try SigningKey.loadOrCreate()
        let pub = SigningKey.publicPKCS1(key)
        func matches(_ content: Data) -> Bool { !content.isEmpty && content.range(of: pub) != nil }

        for c in try await certificates(team: team) {
            if let content = c["certContent"] as? Data, matches(content) { return Self.listed(c, content) }
        }
        let machineID = UUID().uuidString
        let submitted = try await call("submitDevelopmentCSR", team: team,
                                       ["csrContent": try SigningKey.buildCSR(key), "machineName": Self.machineName, "machineId": machineID])
        let requestID = Self.str((submitted["certRequest"] as? [String: Any]) ?? [:], "certRequestId")
        for c in try await certificates(team: team) {
            let content = (c["certContent"] as? Data) ?? Data()
            if (!requestID.isEmpty && Self.str(c, "certificateId") == requestID) || matches(content) {
                var cert = Self.listed(c, content)
                if cert.machineID.isEmpty { cert.machineID = machineID }
                Diagnostics.logApple("portal: new certificate \(cert.serial)")
                return cert
            }
        }
        throw PortalError(message: "Apple issued a certificate but does not list it yet; try again in a minute")
    }

    // MARK: App IDs

    func appIds(team: String) async throws -> [AppId] { Self.list(try await call("listAppIds", team: team), "appIds").map(Self.toAppId) }

    func addAppId(team: String, identifier: String, name: String) async throws -> AppId {
        let r = try await call("addAppId", team: team, ["identifier": identifier, "name": Self.cleanName(name)])
        guard let d = r["appId"] as? [String: Any] else { throw PortalError(message: "addAppId answered without an App ID") }
        return Self.toAppId(d)
    }

    func updateFeatures(team: String, app: AppId, _ features: [String: Any]) async throws -> AppId {
        var body = features; body["appIdId"] = app.id
        let r = try await call("updateAppId", team: team, body)
        return (r["appId"] as? [String: Any]).map(Self.toAppId) ?? app
    }

    func touchAppId(team: String, app: AppId) async throws -> AppId {
        let r = try await call("updateAppId", team: team, ["appIdId": app.id, "name": Self.cleanName(app.name)])
        return (r["appId"] as? [String: Any]).map(Self.toAppId) ?? app
    }

    func deleteAppId(team: String, app: AppId) async throws { try await call("deleteAppId", team: team, ["appIdId": app.id]) }

    // MARK: app groups, profiles, memory

    func groupId(team: String, group: String) async throws -> String? {
        let r = try await call("listApplicationGroups", team: team)
        for g in Self.list(r, "applicationGroupList") where Self.str(g, "identifier") == group { return Self.str(g, "applicationGroup") }
        do {
            let a = try await call("addApplicationGroup", team: team, ["identifier": group, "name": Self.cleanName("NovaForge \(group)")])
            return (a["applicationGroup"] as? [String: Any]).map { Self.str($0, "applicationGroup") }
        } catch { Diagnostics.logApple("portal: cannot create group \(group): \(error.localizedDescription)"); return nil }
    }

    func assignGroup(team: String, app: AppId, groupId: String) async -> Bool {
        if (app.features["APG3427HIY"] as? Bool) != true {
            do { _ = try await updateFeatures(team: team, app: app, ["APG3427HIY": true]) } catch { return false }
        }
        do { try await call("assignApplicationGroupToAppId", team: team, ["appIdId": app.id, "applicationGroups": groupId]); return true }
        catch { return false }
    }

    func profile(team: String, app: AppId) async throws -> Data {
        let r = try await call("downloadTeamProvisioningProfile", team: team, ["appIdId": app.id])
        guard let p = r["provisioningProfile"] as? [String: Any], let data = p["encodedProfile"] as? Data else {
            throw PortalError(message: "Apple sent no provisioning profile")
        }
        return data
    }

    /// Increased Memory Limit on an App ID (works on free teams). Needs a new profile and a reinstall to apply.
    func addIncreasedMemory(team: String, app: AppId) async throws {
        let capability: [String: Any] = [
            "type": "bundleIdCapabilities", "attributes": ["settings": [Any](), "enabled": true],
            "relationships": ["capability": ["data": ["id": "INCREASED_MEMORY_LIMIT", "type": "capabilities"]]]]
        let body: [String: Any] = ["data": [
            "type": "bundleIds", "id": app.id,
            "attributes": ["hasExclusiveManagedCapabilities": false, "teamId": team, "bundleType": "bundle",
                           "identifier": app.identifier, "seedId": team, "name": app.name],
            "relationships": ["bundleIdCapabilities": ["data": [capability]]]]]
        var h = try await headers().filter { $0.0 != "Content-Type" && $0.0 != "Accept" }
        h += [("Content-Type", "application/vnd.api+json"), ("Accept", "application/vnd.api+json")]
        let r: HTTPResponse
        do { r = try await AppleHTTP.send("PATCH", "https://developerservices2.apple.com/services/v1/bundleIds/" + app.id, headers: h, body: AppleHTTP.jsonBody(body)) }
        catch { throw PortalError(message: error.localizedDescription) }
        if !r.ok { throw PortalError(message: "Apple refused Increased Memory Limit (HTTP \(r.status)): \(String(decoding: r.data.prefix(200), as: UTF8.self))") }
    }
}
