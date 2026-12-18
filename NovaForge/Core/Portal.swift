import Foundation

/// Developer services (developerservices2.apple.com, protocol QH65B2):
/// teams, devices, development certificates, App IDs, app groups, profiles,
/// and the v1 bundleIds PATCH that adds Increased Memory Limit.

public struct PortalError: Error, CustomStringConvertible {
    public let message: String
    public let code: Int

    public init(_ message: String, code: Int = 0) {
        self.message = message
        self.code = code
    }

    public var description: String {
        code == 0 ? message : "\(message) (Apple code \(code))"
    }
}

/// `free`: a free Apple ID's team (the Xcode free provisioning membership):
/// 10 App IDs a week, 7-day profiles, 3 apps on a device. Paid teams (the
/// Apple Developer Program) have none of these limits.
public struct Team: Identifiable {
    public let id: String
    public let name: String
    public let kind: String
    public let free: Bool

    public init(id: String, name: String, kind: String, free: Bool) {
        self.id = id
        self.name = name
        self.kind = kind
        self.free = free
    }
}

public struct PortalAppID: Identifiable {
    /// Apple's appIdId.
    public let id: String
    public let identifier: String
    public let name: String
    public let features: [String: Any]
    /// Unix seconds; 0 when Apple gives none (paid teams).
    public let expires: TimeInterval

    public init(id: String, identifier: String, name: String,
                features: [String: Any], expires: TimeInterval) {
        self.id = id
        self.identifier = identifier
        self.name = name
        self.features = features
        self.expires = expires
    }

    public var expiresAt: Date? {
        expires > 0 ? Date(timeIntervalSince1970: expires) : nil
    }

    public var daysLeft: Int? {
        guard expires > 0 else { return nil }
        let seconds = expires - Date().timeIntervalSince1970
        return Int((seconds / 86400).rounded(.down))
    }
}

/// A development certificate: DER, its key, the serial AltStore-family apps
/// match ALTCertificateID against, and the machineId sent with the CSR (the
/// password of ALTCertificate.p12).
public struct DevCert {
    public var der: Data
    public var key: RSAKey
    public var serial: String
    public var machineID: String

    public init(der: Data, key: RSAKey, serial: String, machineID: String) {
        self.der = der
        self.key = key
        self.serial = serial
        self.machineID = machineID
    }
}

/// A development certificate as a certificates list shows it: serial, the
/// machine name the tool that made it gave, expiry (unix seconds), whether
/// NovaForge signs with it.
public struct CertSummary: Identifiable {
    public let serial: String
    public let name: String
    public let expires: TimeInterval
    public let current: Bool

    public var id: String { serial }

    public init(serial: String, name: String, expires: TimeInterval, current: Bool) {
        self.serial = serial
        self.name = name
        self.expires = expires
        self.current = current
    }
}

public final class PortalClient {
    public static let machineName = "NovaForge"
    /// submitDevelopmentCSR's code when the team has no room for a certificate.
    public static let certsFull = 7460
    /// App IDs a free team may hold at once (they expire 7 days after creation).
    public static let freeAppIDs = 10

    public let gs: GrandSlam
    public var account: Account

    public init(gs: GrandSlam, account: Account) {
        self.gs = gs
        self.account = account
    }

    // MARK: - Plumbing

    private func headers() async throws -> [String: String] {
        let anisette: AnisetteHeaders
        do {
            anisette = try await gs.portalHeaders()
        } catch {
            throw PortalError("\(error)")
        }
        var headers = gs.baseHeaders(asJSON: false)
        for (name, value) in anisette.pairs() {
            headers[name] = value
        }
        headers["X-Apple-GS-Token"] = account.xcodeToken
        headers["X-Apple-I-Identity-Id"] = account.adsid
        return headers
    }

    public func call(endpoint: String, teamID: String? = nil,
                     body: [String: Any] = [:]) async throws -> [String: Any] {
        let platform = endpoint == "listTeams" ? "" : "ios/"
        let url = "https://developerservices2.apple.com/services/QH65B2/"
            + "\(platform)\(endpoint).action?clientId=XABBG36SBA"
        var payload = body
        payload["clientId"] = "XABBG36SBA"
        payload["protocolVersion"] = "QH65B2"
        payload["requestId"] = UUID().uuidString.uppercased()
        payload["userLocale"] = ["en_US"]
        if let teamID = teamID, !teamID.isEmpty {
            payload["teamId"] = teamID
        }
        let requestHeaders = try await headers()
        let result: HTTPResult
        do {
            result = try await gs.http.post(url: url, headers: requestHeaders,
                                            body: Plist.serialize(payload))
        } catch {
            throw PortalError("developer services: \(error)")
        }
        guard let reply = Plist.parse(result.data) else {
            let text = String(decoding: result.data.prefix(160), as: UTF8.self)
            throw PortalError("developer services answered HTTP \(result.status): \(text)")
        }
        let code = Plist.int(reply, "resultCode") ?? 0
        if code != 0 {
            var message = Plist.string(reply, "userString")
            if message.isEmpty {
                message = Plist.string(reply, "resultString")
            }
            if message.isEmpty {
                message = "refused"
            }
            NovaLog.log("portal: \(endpoint) -> \(code) \(message)")
            throw PortalError(message, code: code)
        }
        return reply
    }

    // MARK: - Teams and devices

    public func teams() async throws -> [Team] {
        let reply = try await call(endpoint: "listTeams")
        return Plist.array(reply, "teams").map { entry in
            Team(id: Plist.string(entry, "teamId"),
                 name: Plist.string(entry, "name"),
                 kind: Plist.string(entry, "type"),
                 free: Self.isFree(entry))
        }
    }

    /// Whether listTeams describes a free team: a company is paid; an
    /// individual is free when its only membership is the free one (no
    /// memberships at all: treated as free, the stricter case).
    static func isFree(_ team: [String: Any]) -> Bool {
        let kind = Plist.string(team, "type")
        if kind == "Company/Organization" || kind == "In-House" {
            return false
        }
        let names = Plist.array(team, "memberships").map {
            Plist.string($0, "name").lowercased()
        }
        return names.isEmpty || (names.count == 1 && names[0].contains("free"))
    }

    /// Registers the device unless the team already has it.
    public func ensureDevice(teamID: String, udid: String, name: String) async throws {
        func normalized(_ value: String) -> String {
            value.replacingOccurrences(of: "-", with: "").lowercased()
        }
        let reply = try await call(endpoint: "listDevices", teamID: teamID)
        for device in Plist.array(reply, "devices") {
            if normalized(Plist.string(device, "deviceNumber")) == normalized(udid) {
                return
            }
        }
        _ = try await call(endpoint: "addDevice", teamID: teamID,
                           body: ["deviceNumber": udid, "name": name])
    }

    // MARK: - Certificates

    public func certificates(teamID: String) async throws -> [[String: Any]] {
        let reply = try await call(endpoint: "listAllDevelopmentCerts", teamID: teamID)
        return Plist.array(reply, "certificates")
    }

    /// The team's development certificates, newest expiry last.
    public func certificateList(teamID: String) async throws -> [CertSummary] {
        let key = Self.loadKey()
        let modulus = key.flatMap { try? $0.publicKeyPKCS1() }
        var out: [CertSummary] = []
        for entry in try await certificates(teamID: teamID) {
            let content = Plist.data(entry, "certContent") ?? Data()
            let info = try? DER.certInfo(der: content)
            var expires = Self.unix(entry["expirationDate"])
            if expires == 0, let info = info {
                expires = info.notAfter
            }
            var current = false
            if let info = info, let modulus = modulus {
                current = Self.spkiMatches(info.spki, pkcs1Public: modulus)
            }
            var name = Plist.string(entry, "machineName")
            if name.isEmpty {
                name = Plist.string(entry, "name")
            }
            if name.isEmpty {
                name = "Unnamed"
            }
            out.append(CertSummary(serial: Self.serial(of: entry), name: name,
                                   expires: expires, current: current))
        }
        out.sort { $0.expires < $1.expires }
        return out
    }

    public func revoke(teamID: String, serial: String) async throws {
        _ = try await call(endpoint: "revokeDevelopmentCert", teamID: teamID,
                           body: ["serialNumber": serial])
    }

    /// Our development certificate and its key, reused while Apple still
    /// lists it; a new one otherwise. When the team has no room (7460),
    /// nothing is revoked here: a certificate NovaForge cannot sign with is
    /// another tool's, or NovaForge's on another device with this Apple ID,
    /// and revoking it stops that one's apps; the caller asks.
    public func certificate(teamID: String) async throws -> DevCert {
        let key: RSAKey
        let modulus: Data
        do {
            key = try Self.loadOrCreateKey()
            modulus = try key.publicKeyPKCS1()
        } catch {
            throw PortalError("\(error)")
        }
        for entry in try await certificates(teamID: teamID) {
            guard let content = Plist.data(entry, "certContent") else { continue }
            if let info = try? DER.certInfo(der: content),
               Self.spkiMatches(info.spki, pkcs1Public: modulus) {
                return Self.listed(entry, content: content, key: key)
            }
        }
        let machineID = UUID().uuidString.uppercased()
        let csr: String
        do {
            csr = try CryptoMore.buildCSR(key: key)
        } catch {
            throw PortalError("\(error)")
        }
        let submitted = try await call(
            endpoint: "submitDevelopmentCSR", teamID: teamID,
            body: ["csrContent": csr,
                   "machineName": Self.machineName,
                   "machineId": machineID])
        let request = Plist.dict(submitted, "certRequest") ?? [:]
        let requestID = Plist.string(request, "certRequestId")
        for entry in try await certificates(teamID: teamID) {
            let content = Plist.data(entry, "certContent") ?? Data()
            var matchesKey = false
            if let info = try? DER.certInfo(der: content) {
                matchesKey = Self.spkiMatches(info.spki, pkcs1Public: modulus)
            }
            if (!requestID.isEmpty
                && Plist.string(entry, "certificateId") == requestID) || matchesKey {
                var cert = Self.listed(entry, content: content, key: key)
                if cert.machineID.isEmpty {
                    cert.machineID = machineID
                }
                NovaLog.log("portal: new certificate \(cert.serial)")
                return cert
            }
        }
        throw PortalError(
            "Apple issued a certificate but does not list it yet; try again in a minute")
    }

    /// Import: the key of a certificate the team still lists (NovaForge's on
    /// another device, exported there) becomes the one NovaForge signs
    /// with, so both devices sign with one certificate and neither has to
    /// revoke the other's. Returns the certificate serial.
    public func adopt(teamID: String, certDER: Data, key: RSAKey) async throws -> String {
        let info: DER.CertInfo
        do {
            info = try DER.certInfo(der: certDER)
        } catch {
            throw PortalError("\(error)")
        }
        let modulus: Data
        do {
            modulus = try key.publicKeyPKCS1()
        } catch {
            throw PortalError("\(error)")
        }
        guard Self.spkiMatches(info.spki, pkcs1Public: modulus) else {
            throw PortalError("The key in the file does not belong to its certificate.")
        }
        var listed: [String: Any]?
        for entry in try await certificates(teamID: teamID) {
            if Plist.data(entry, "certContent") == certDER {
                listed = entry
                break
            }
        }
        guard let entry = listed else {
            throw PortalError(
                "This Apple ID does not list that certificate: it belongs to another "
                + "Apple ID, or it was revoked. Export it again where NovaForge signs with it.")
        }
        do {
            try NovaForgePaths.writePrivate(try key.externalRepresentation(),
                                            to: NovaForgePaths.file("signing-key.der"))
        } catch {
            throw PortalError("\(error)")
        }
        return Self.listed(entry, content: certDER, key: key).serial
    }

    private static func listed(_ entry: [String: Any], content: Data,
                               key: RSAKey) -> DevCert {
        DevCert(der: content, key: key, serial: serial(of: entry),
                machineID: Plist.string(entry, "machineId"))
    }

    private static func serial(of entry: [String: Any]) -> String {
        let serial = Plist.string(entry, "serialNumber")
        return serial.isEmpty ? Plist.string(entry, "serialNum") : serial
    }

    static func spkiMatches(_ spki: Data, pkcs1Public: Data) -> Bool {
        !pkcs1Public.isEmpty && spki.range(of: pkcs1Public) != nil
    }

    private static func loadKey() -> RSAKey? {
        guard let data = try? Data(contentsOf: NovaForgePaths.file("signing-key.der"))
        else {
            return nil
        }
        return try? CryptoMore.rsaLoad(externalRepresentation: data)
    }

    private static func loadOrCreateKey() throws -> RSAKey {
        if let key = loadKey() {
            return key
        }
        NovaLog.log("portal: generating a 2048-bit signing key")
        let key = try CryptoMore.rsaGenerate(bits: 2048)
        try NovaForgePaths.writePrivate(try key.externalRepresentation(),
                                        to: NovaForgePaths.file("signing-key.der"))
        return key
    }

    // MARK: - App IDs

    public func appIDs(teamID: String) async throws -> [PortalAppID] {
        let reply = try await call(endpoint: "listAppIds", teamID: teamID)
        return Plist.array(reply, "appIds").map { Self.toAppID($0) }
    }

    public func addAppID(teamID: String, identifier: String,
                         name: String) async throws -> PortalAppID {
        let reply = try await call(endpoint: "addAppId", teamID: teamID,
                                   body: ["identifier": identifier,
                                          "name": Self.cleanName(name)])
        guard let entry = Plist.dict(reply, "appId") else {
            throw PortalError("addAppId answered without an App ID")
        }
        return Self.toAppID(entry)
    }

    public func updateFeatures(teamID: String, app: PortalAppID,
                               features: [String: Any]) async throws -> PortalAppID {
        var body = features
        body["appIdId"] = app.id
        let reply = try await call(endpoint: "updateAppId", teamID: teamID, body: body)
        if let entry = Plist.dict(reply, "appId") {
            return Self.toAppID(entry)
        }
        return app
    }

    /// A harmless update (same name). Returns the App ID as Apple now lists it.
    public func touchAppID(teamID: String, app: PortalAppID) async throws -> PortalAppID {
        let reply = try await call(endpoint: "updateAppId", teamID: teamID,
                                   body: ["appIdId": app.id,
                                          "name": Self.cleanName(app.name)])
        if let entry = Plist.dict(reply, "appId") {
            return Self.toAppID(entry)
        }
        return app
    }

    public func deleteAppID(teamID: String, app: PortalAppID) async throws {
        _ = try await call(endpoint: "deleteAppId", teamID: teamID,
                           body: ["appIdId": app.id])
    }

    private static func toAppID(_ entry: [String: Any]) -> PortalAppID {
        PortalAppID(id: Plist.string(entry, "appIdId"),
                    identifier: Plist.string(entry, "identifier"),
                    name: Plist.string(entry, "name"),
                    features: Plist.dict(entry, "features") ?? [:],
                    expires: unix(entry["expirationDate"]))
    }

    /// Apple accepts letters, digits and spaces in App ID names.
    static func cleanName(_ name: String) -> String {
        let cleaned = String(name.map { character -> Character in
            if character == " " { return character }
            if character.isASCII && (character.isLetter || character.isNumber) {
                return character
            }
            return " "
        })
        let trimmed = cleaned.split(separator: " ").joined(separator: " ")
        if trimmed.isEmpty {
            return "NovaForge App"
        }
        return String(trimmed.prefix(60))
    }

    // MARK: - App groups and profiles

    /// The portal's id of an app group, created when missing; nil when the
    /// team refuses groups.
    public func groupID(teamID: String, group: String) async throws -> String? {
        let reply = try await call(endpoint: "listApplicationGroups", teamID: teamID)
        for entry in Plist.array(reply, "applicationGroupList") {
            if Plist.string(entry, "identifier") == group {
                return Plist.string(entry, "applicationGroup")
            }
        }
        do {
            let created = try await call(
                endpoint: "addApplicationGroup", teamID: teamID,
                body: ["identifier": group,
                       "name": Self.cleanName("NovaForge \(group)")])
            if let entry = Plist.dict(created, "applicationGroup") {
                return Plist.string(entry, "applicationGroup")
            }
            return nil
        } catch let error as PortalError {
            NovaLog.log("portal: cannot create group \(group): \(error)")
            return nil
        }
    }

    /// Enables App Groups on the App ID when it is off and assigns the
    /// group. False when the team refuses.
    public func assignGroup(teamID: String, app: PortalAppID,
                            groupID: String) async throws -> Bool {
        if !Plist.bool(app.features, "APG3427HIY") {
            do {
                _ = try await updateFeatures(teamID: teamID, app: app,
                                             features: ["APG3427HIY": true])
            } catch is PortalError {
                return false
            }
        }
        do {
            _ = try await call(endpoint: "assignApplicationGroupToAppId",
                               teamID: teamID,
                               body: ["appIdId": app.id,
                                      "applicationGroups": groupID])
            return true
        } catch is PortalError {
            return false
        }
    }

    public func profile(teamID: String, app: PortalAppID) async throws -> Data {
        let reply = try await call(endpoint: "downloadTeamProvisioningProfile",
                                   teamID: teamID, body: ["appIdId": app.id])
        let profile = Plist.dict(reply, "provisioningProfile") ?? [:]
        guard let encoded = Plist.data(profile, "encodedProfile") else {
            throw PortalError("Apple sent no provisioning profile")
        }
        return encoded
    }

    /// Increased Memory Limit on an App ID (works on free teams). Needs a
    /// new profile and a reinstall to apply.
    public func addIncreasedMemory(teamID: String, app: PortalAppID) async throws {
        let capability: [String: Any] = [
            "type": "bundleIdCapabilities",
            "attributes": ["settings": [Any](), "enabled": true] as [String: Any],
            "relationships": [
                "capability": [
                    "data": ["id": "INCREASED_MEMORY_LIMIT", "type": "capabilities"],
                ] as [String: Any],
            ] as [String: Any],
        ]
        let body: [String: Any] = [
            "data": [
                "type": "bundleIds",
                "id": app.id,
                "attributes": [
                    "hasExclusiveManagedCapabilities": false,
                    "teamId": teamID,
                    "bundleType": "bundle",
                    "identifier": app.identifier,
                    "seedId": teamID,
                    "name": app.name,
                ] as [String: Any],
                "relationships": [
                    "bundleIdCapabilities": ["data": [capability]] as [String: Any],
                ] as [String: Any],
            ] as [String: Any],
        ]
        var requestHeaders = try await headers()
        requestHeaders["Content-Type"] = "application/vnd.api+json"
        requestHeaders["Accept"] = "application/vnd.api+json"
        let payload = (try? JSONSerialization.data(
            withJSONObject: body, options: [.sortedKeys])) ?? Data()
        let result: HTTPResult
        do {
            result = try await gs.http.patch(
                url: "https://developerservices2.apple.com/services/v1/bundleIds/" + app.id,
                headers: requestHeaders, body: payload)
        } catch {
            throw PortalError("\(error)")
        }
        if !result.ok {
            let text = String(decoding: result.data.prefix(200), as: UTF8.self)
            throw PortalError(
                "Apple refused Increased Memory Limit (HTTP \(result.status)): \(text)")
        }
    }

    // MARK: - Dates

    /// Plist dates arrive as Date; anything else counts as no date (0).
    private static func unix(_ value: Any?) -> TimeInterval {
        if let date = value as? Date {
            return date.timeIntervalSince1970
        }
        if let date = value as? NSDate {
            return date.timeIntervalSince1970
        }
        return 0
    }
}
