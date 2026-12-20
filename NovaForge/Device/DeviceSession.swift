import Darwin
import Foundation

/// One live connection to this device: control channel + TLS-PSK
/// CDTunnel + our TCP stack + RSD service map, and the lockdown-style
/// services reached through it (AFC, installation_proxy, misagent,
/// lockdown GetValue).
///
/// The WireGuard loopback (WGLoop) makes 10.7.0.1 behave like this
/// iPhone itself, so the device's own RemotePairing service answers
/// there (port 49152, or another dynamic port). Pair-verify with the
/// saved pairing record yields the X25519 secret that keys both the
/// encrypted control channel and the TLS-PSK tunnel; inside the
/// tunnel, RSD lists the service ports.
///
/// On mobile data the VPN carries the connection but the device's
/// services refuse it, so installing and refreshing need Wi-Fi; that
/// is checked first (en0 IPv4 + the UDP echo through the loopback),
/// before any port is knocked on.
///
/// Threading: every operation is blocking socket IO, so the public
/// async API runs it on a private serial queue — never the main
/// thread, and operations cannot interleave on the tunnel. `close()`
/// is callable from anywhere and unblocks a pending operation by
/// shutting the sockets down and failing the TCP stack.
///
/// Port of: device/session.py + device/services.py +
/// device/rppairing.py (client side). JIT lives in Device/JIT.swift
/// on top of `openService`. misagent profile removal is not in the original
/// services, so there is no removeProfile here.
/// NOTE: not compiled/tested yet; ported line by line from the Python.
public struct DeviceSessionError: Error, CustomStringConvertible, LocalizedError {
    public enum Kind {
        case notPaired
        case noRoute
        case other
    }
    public let message: String
    public let kind: Kind
    public init(_ message: String, kind: Kind = .other) {
        self.message = message
        self.kind = kind
    }
    public var description: String { message }
    public var errorDescription: String? { message }
}

public struct InstalledAppInfo: Identifiable {
    public var id: String { bundleID }
    public let bundleID: String
    public let name: String
    public let version: String
    /// installation_proxy SignerIdentity, e.g. "Apple Development:
    /// name (TEAMID)" for development-signed apps, "Apple iPhone
    /// OS Application Signing" for App Store apps.
    public let signerIdentity: String
    /// installation_proxy ProfileValidated flag.
    public let profileValidated: Bool
    /// Team id from the app's entitlements, when present.
    public let teamID: String
    public init(bundleID: String, name: String, version: String,
                signerIdentity: String = "",
                profileValidated: Bool = false,
                teamID: String = "") {
        self.bundleID = bundleID
        self.name = name
        self.version = version
        self.signerIdentity = signerIdentity
        self.profileValidated = profileValidated
        self.teamID = teamID
    }

    /// Development-signed (installed through pairing / a signing
    /// tool), as opposed to an App Store app.
    public var isDevelopmentSigned: Bool {
        let signer = signerIdentity
        if signer.contains("Apple Development")
            || signer.contains("iPhone Developer")
            || signer.contains("Development:") {
            return true
        }
        // A validated provisioning profile plus a team id in the
        // entitlements only happens for development installs.
        return profileValidated && !teamID.isEmpty
            && !signer.contains("Application Signing")
    }
}

public struct InstalledProfileInfo: Identifiable {
    public var id: String { uuid }
    public let uuid: String
    public let name: String
    public let appID: String
    public let expires: Date?
    public init(uuid: String, name: String, appID: String,
                expires: Date?) {
        self.uuid = uuid
        self.name = name
        self.appID = appID
        self.expires = expires
    }
}

public final class DeviceSession {
    private let record: PairingRecord
    private let queue = DispatchQueue(label: "novaforge.device-session")
    private let stateLock = NSLock()
    private var tunnel: DeviceTunnel?
    private var services: [String: UInt16] = [:]
    private var properties: [String: RemoteXPCValue] = [:]
    private var udidValue: String
    private var deviceNameValue: String
    private var deviceModelValue: String

    init(record: PairingRecord) {
        self.record = record
        self.udidValue = record.peer.udid
        self.deviceNameValue = record.peer.name
        self.deviceModelValue = record.peer.model
    }

    deinit {
        close()
    }

    // MARK: Device info (from RSD properties once connected,
    // the pairing record before that)

    public var udid: String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return udidValue
    }

    public var deviceName: String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return deviceNameValue
    }

    public var deviceModel: String {
        stateLock.lock()
        defer { stateLock.unlock() }
        return deviceModelValue
    }

    public var isConnected: Bool {
        stateLock.lock()
        let current = tunnel
        stateLock.unlock()
        return current?.isAlive ?? false
    }

    /// RSD service names the device offered (empty until connected).
    public var serviceNames: [String] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return services.keys.sorted()
    }

    /// String-valued RSD device properties (empty until connected).
    public var deviceProperties: [String: String] {
        stateLock.lock()
        defer { stateLock.unlock() }
        var out: [String: String] = [:]
        for (name, value) in properties {
            if let string = value.stringValue {
                out[name] = string
            }
        }
        return out
    }

    // MARK: Public async API

    /// Opens the tunnel + RSD session. A no-op when already connected
    /// and alive (the original opened once, early, and reused it).
    public func connect() async throws {
        try await runBlocking { try self.connectBlocking() }
    }

    /// Closes the session from any thread; a pending operation fails
    /// with "connection closed" instead of hanging.
    public func close() {
        stateLock.lock()
        let current = tunnel
        tunnel = nil
        services = [:]
        properties = [:]
        stateLock.unlock()
        current?.close()
    }

    /// Uploads the IPA to /PublicStaging over AFC and installs it as a
    /// developer package via installation_proxy. `progress` receives
    /// honest stage strings ("Uploading 42%", then the device's own
    /// install statuses with their percent) on the main queue.
    public func installIPA(at url: URL,
                           progress: @escaping (String) -> Void) async throws {
        let report: (String) -> Void = { message in
            DispatchQueue.main.async { progress(message) }
        }
        try await runBlocking {
            try self.installBlocking(url: url, progress: report)
        }
    }

    public func installedApps() async throws -> [InstalledAppInfo] {
        try await runBlocking { try self.installedAppsBlocking() }
    }

    /// Installs a provisioning profile via misagent: an installed app
    /// signed with a certificate the profile lists runs until the new
    /// profile expires (the refresh path).
    public func installProfile(_ data: Data) async throws {
        try await runBlocking { try self.installProfileBlocking(data) }
    }

    public func installedProfiles() async throws -> [InstalledProfileInfo] {
        try await runBlocking { try self.installedProfilesBlocking() }
    }

    /// True/False for Developer Mode, nil when the device does not say.
    public func developerMode() async throws -> Bool? {
        try await runBlocking { try self.developerModeBlocking() }
    }

    public func uninstallApp(bundleID: String) async throws {
        try await runBlocking { try self.uninstallBlocking(bundleID) }
    }

    /// True when RSD offered this service on the live session.
    public func hasService(_ name: String) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return services[name] != nil
    }

    /// Runs blocking work on the session's serial queue (the JIT
    /// flow: cryptexd, app service, debugserver setup). The work
    /// must not call the async API above (it would deadlock).
    func performBlocking<T>(
        _ work: @escaping () throws -> T) async throws -> T {
        try await runBlocking(work)
    }

    /// A raw tunnel TCP connection to an RSD service, for the
    /// RemoteXPC services (cryptexd, CoreDevice app service) and
    /// debugserver. Blocking; call on the session queue.
    func openService(_ names: [String]) throws -> DeviceTCPConnection {
        try snapshot().connect(names: names)
    }

    // MARK: Blocking plumbing

    private func runBlocking<T>(
        _ work: @escaping () throws -> T) async throws -> T {
        do {
            return try await withCheckedThrowingContinuation { continuation in
                queue.async {
                    do {
                        continuation.resume(returning: try work())
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
        } catch let error as DeviceSessionError {
            throw error
        } catch {
            throw DeviceSessionError("\(error)")
        }
    }

    private func snapshot() throws -> DeviceServiceSnapshot {
        stateLock.lock()
        let current = tunnel
        let listed = services
        stateLock.unlock()
        guard let current = current, current.isAlive else {
            throw DeviceSessionError(
                "Not connected to the device. Connect first.")
        }
        return DeviceServiceSnapshot(tunnel: current, services: listed)
    }

    private func connectBlocking() throws {
        if isConnected { return }
        close()
        try DeviceRoute.check()
        let opened = try DeviceTunnel.open(record: record)
        do {
            let rsd = try opened.stack.connect(port: opened.rsdPort)
            let handshake: (services: [String: UInt16],
                            properties: [String: RemoteXPCValue])
            do {
                handshake = try RemoteXPCConnection.rsdHandshake(
                    conn: rsd, hostUUID: DeviceRoute.hostUUID())
            } catch {
                rsd.close()
                throw error
            }
            rsd.close()
            stateLock.lock()
            tunnel = opened
            services = handshake.services
            properties = handshake.properties
            if let value = handshake.properties["UniqueDeviceID"]?
                .stringValue, !value.isEmpty {
                udidValue = value
            }
            if let value = handshake.properties["DeviceName"]?
                .stringValue, !value.isEmpty {
                deviceNameValue = value
            }
            if let value = handshake.properties["ProductType"]?
                .stringValue, !value.isEmpty {
                deviceModelValue = value
            }
            stateLock.unlock()
            NovaLog.log("device: RSD lists \(handshake.services.count) "
                        + "services; afc="
                        + "\(handshake.services.keys.contains { $0.contains("afc") })"
                        + " install="
                        + "\(handshake.services.keys.contains { $0.contains("installation_proxy") })")
        } catch let error as DeviceSessionError {
            opened.close()
            throw error
        } catch {
            opened.close()
            throw DeviceSessionError("RSD: \(error)")
        }
    }

    // MARK: Install / apps / profiles (blocking, on `queue`)

    private func installBlocking(url: URL,
                                 progress: (String) -> Void) throws {
        let snap = try snapshot()
        let size: Int
        do {
            let attributes = try FileManager.default
                .attributesOfItem(atPath: url.path)
            size = (attributes[.size] as? NSNumber)?.intValue ?? 0
        } catch {
            throw DeviceSessionError("cannot read \(url.lastPathComponent): "
                                     + "\(error.localizedDescription)")
        }
        guard size > 0 else {
            throw DeviceSessionError("\(url.lastPathComponent) is empty")
        }
        let suffix = CryptoMore.randomData(count: 6)
            .map { String(format: "%02x", Int($0)) }.joined()
        let remote = "/PublicStaging/novaforge-\(suffix).ipa"
        let started = ProcessInfo.processInfo.systemUptime
        let afc = try DeviceAFC.open(snap)
        do {
            try? afc.mkdir("/PublicStaging")
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            try afc.writeFile(path: remote, handle: handle, total: size) {
                done, total in
                progress("Uploading \(done * 100 / max(total, 1))%")
            }
        } catch {
            afc.close()
            throw error
        }
        afc.close()
        let seconds = max(ProcessInfo.processInfo.systemUptime - started,
                          0.001)
        NovaLog.log("install: sent \(size / 1_000_000) MB in "
                    + String(format: "%.1f", seconds) + " s ("
                    + String(format: "%.1f", Double(size) / 1e6 / seconds)
                    + " MB/s)")
        defer {
            // Best effort: the staged IPA is removed either way.
            if let cleanup = try? DeviceAFC.open(snap) {
                try? cleanup.remove(remote)
                cleanup.close()
            }
        }
        let service = try DeviceServiceConn.open(
            snap, names: DeviceServiceNames.install)
        defer { service.close() }
        try service.send([
            "Command": "Install",
            "ClientOptions": ["PackageType": "Developer"],
            "PackagePath": remote,
        ])
        while true {
            let reply = try service.recv(timeout: 300)
            if let failure = reply["Error"] {
                let description = Plist.string(reply, "ErrorDescription")
                let detail = Plist.string(reply, "ErrorDetail")
                NovaLog.log("install: device error \(failure) "
                            + "\(description) \(detail)")
                throw DeviceSessionError(
                    "install failed: \(failure)"
                    + (description.isEmpty ? "" : " — \(description)")
                    + (detail.isEmpty ? "" : " (\(detail))"))
            }
            let status = Plist.string(reply, "Status")
            NovaLog.log("install: \(status) "
                        + "\(Plist.int(reply, "PercentComplete") ?? 0)%")
            if status == "Complete" {
                progress("Complete 100%")
                return
            }
            let percent = Plist.int(reply, "PercentComplete") ?? 0
            progress(percent > 0 ? "\(status) \(percent)%" : status)
        }
    }

    private func installedAppsBlocking() throws -> [InstalledAppInfo] {
        let snap = try snapshot()
        let service = try DeviceServiceConn.open(
            snap, names: DeviceServiceNames.install)
        defer { service.close() }
        try service.send([
            "Command": "Browse",
            "ClientOptions": [
                "ApplicationType": "User",
                "ReturnAttributes": [
                    "CFBundleIdentifier", "CFBundleDisplayName",
                    "CFBundleName", "CFBundleShortVersionString",
                    "CFBundleVersion", "SignerIdentity",
                    "ProfileValidated", "Path", "Entitlements",
                ],
            ],
        ])
        var apps: [InstalledAppInfo] = []
        while true {
            let reply = try service.recv()
            if let listed = reply["CurrentList"] as? [Any] {
                for entry in listed {
                    guard let app = Plist.asDict(entry) else { continue }
                    let bundleID = Plist.string(app, "CFBundleIdentifier")
                    if bundleID.isEmpty { continue }
                    var name = Plist.string(app, "CFBundleDisplayName")
                    if name.isEmpty {
                        name = Plist.string(app, "CFBundleName")
                    }
                    if name.isEmpty { name = bundleID }
                    var version = Plist.string(
                        app, "CFBundleShortVersionString")
                    if version.isEmpty {
                        version = Plist.string(app, "CFBundleVersion")
                    }
                    let entitlements = Plist.dict(app, "Entitlements")
                        ?? [:]
                    var teamID = Plist.string(
                        entitlements,
                        "com.apple.developer.team-identifier")
                    if teamID.isEmpty {
                        let appIdentifier = Plist.string(
                            entitlements, "application-identifier")
                        if let dot = appIdentifier.firstIndex(of: ".") {
                            teamID = String(
                                appIdentifier[..<dot])
                        }
                    }
                    apps.append(InstalledAppInfo(
                        bundleID: bundleID, name: name,
                        version: version,
                        signerIdentity: Plist.string(
                            app, "SignerIdentity"),
                        profileValidated: Plist.bool(
                            app, "ProfileValidated"),
                        teamID: teamID))
                }
            }
            if let failure = reply["Error"] {
                throw DeviceSessionError("listing apps failed: \(failure)")
            }
            if Plist.string(reply, "Status") == "Complete" {
                return apps.sorted {
                    $0.name.lowercased() < $1.name.lowercased()
                }
            }
        }
    }

    private func uninstallBlocking(_ bundleID: String) throws {
        let snap = try snapshot()
        let service = try DeviceServiceConn.open(
            snap, names: DeviceServiceNames.install)
        defer { service.close() }
        try service.send([
            "Command": "Uninstall",
            "ApplicationIdentifier": bundleID,
        ])
        while true {
            let reply = try service.recv(timeout: 120)
            if let failure = reply["Error"] {
                throw DeviceSessionError("uninstall failed: \(failure)")
            }
            if Plist.string(reply, "Status") == "Complete" {
                return
            }
        }
    }

    private func installProfileBlocking(_ data: Data) throws {
        let snap = try snapshot()
        let service = try DeviceServiceConn.open(
            snap, names: DeviceServiceNames.misagent)
        let reply: [String: Any]
        do {
            reply = try service.request([
                "MessageType": "Install",
                "Profile": data,
                "ProfileType": "Provisioning",
            ])
        } catch {
            service.close()
            throw error
        }
        service.close()
        let status = Plist.int(reply, "Status")
        if status != 0 {
            throw DeviceSessionError(
                "the device refused the profile (status "
                + "\(status.map { String($0) } ?? "unknown"))")
        }
    }

    private func installedProfilesBlocking() throws -> [InstalledProfileInfo] {
        let snap = try snapshot()
        var lastStatus: Int?
        for kind in ["CopyAll", "Copy"] {
            let service = try DeviceServiceConn.open(
                snap, names: DeviceServiceNames.misagent)
            let reply: [String: Any]
            do {
                reply = try service.request([
                    "MessageType": kind,
                    "ProfileType": "Provisioning",
                ])
            } catch {
                service.close()
                throw error
            }
            service.close()
            lastStatus = Plist.int(reply, "Status")
            var rawProfiles: [Data] = []
            if let payload = reply["Payload"] as? [Any] {
                for entry in payload {
                    if let data = entry as? Data {
                        rawProfiles.append(data)
                    } else if let data = entry as? NSData {
                        rawProfiles.append(data as Data)
                    }
                }
            } else if let payload = Plist.data(reply, "Payload") {
                rawProfiles = [payload]
            }
            if lastStatus == 0 && !rawProfiles.isEmpty {
                return Self.parseProfiles(rawProfiles)
            }
            if lastStatus == 0 && reply["Payload"] != nil {
                return []
            }
        }
        throw DeviceSessionError(
            "the device would not list its profiles (status "
            + "\(lastStatus.map { String($0) } ?? "unknown"))")
    }

    /// The plist inside a .mobileprovision (CMS-wrapped), as the
    /// original's profile parsing: UUID, Name, the bundle id from
    /// Entitlements.application-identifier without the team prefix,
    /// and ExpirationDate.
    private static func parseProfiles(
        _ rawProfiles: [Data]) -> [InstalledProfileInfo] {
        var out: [InstalledProfileInfo] = []
        for raw in rawProfiles {
            guard let start = raw.range(of: Data("<?xml".utf8)),
                  let end = raw.range(of: Data("</plist>".utf8),
                                      options: .backwards) else {
                NovaLog.log("device: a profile on the phone has no plist; "
                            + "skipping it")
                continue
            }
            let plistData = raw.subdata(
                in: start.lowerBound..<end.upperBound)
            guard let plist = Plist.parse(plistData) else {
                NovaLog.log("device: a profile on the phone did not "
                            + "parse; skipping it")
                continue
            }
            let uuid = Plist.string(plist, "UUID")
            if uuid.isEmpty { continue }
            let entitlements = Plist.dict(plist, "Entitlements") ?? [:]
            let appIdentifier = Plist.string(
                entitlements, "application-identifier")
            var appID = appIdentifier
            if let dot = appIdentifier.firstIndex(of: ".") {
                appID = String(appIdentifier[appIdentifier.index(after: dot)...])
            }
            out.append(InstalledProfileInfo(
                uuid: uuid,
                name: Plist.string(plist, "Name"),
                appID: appID,
                expires: plist["ExpirationDate"] as? Date))
        }
        return out.sorted { $0.name.lowercased() < $1.name.lowercased() }
    }

    private func developerModeBlocking() throws -> Bool? {
        let snap = try snapshot()
        let service = try DeviceServiceConn.open(
            snap, names: DeviceServiceNames.lockdown)
        let reply: [String: Any]
        do {
            reply = try service.request([
                "Label": "NovaForge",
                "Request": "GetValue",
                "Domain": "com.apple.security.mac.amfi",
                "Key": "DeveloperModeStatus",
            ])
        } catch {
            service.close()
            throw error
        }
        service.close()
        guard let value = reply["Value"], Plist.isBoolValue(value) else {
            return nil
        }
        if let number = value as? NSNumber {
            return number.boolValue
        }
        return value as? Bool
    }
}

private enum DeviceServiceNames {
    static let lockdown = ["com.apple.mobile.lockdown.remote.trusted",
                           "com.apple.mobile.lockdown.remote.untrusted"]
    static let afc = ["com.apple.afc.shim.remote",
                      "com.apple.afc.remote", "com.apple.afc"]
    static let install = [
        "com.apple.mobile.installation_proxy.shim.remote",
        "com.apple.mobile.installation_proxy.remote",
        "com.apple.mobile.installation_proxy"]
    static let misagent = ["com.apple.misagent.shim.remote",
                           "com.apple.misagent.remote",
                           "com.apple.misagent"]
}

/// A connected tunnel plus its RSD service map, captured at the start
/// of an operation so `close()` can tear the tunnel down under it.
fileprivate struct DeviceServiceSnapshot {
    let tunnel: DeviceTunnel
    let services: [String: UInt16]

    func port(for names: [String]) throws -> UInt16 {
        for name in names {
            if let port = services[name] {
                return port
            }
        }
        throw DeviceSessionError(
            "the device does not offer \(names[0]) (Developer Mode off?)")
    }

    func connect(names: [String]) throws -> DeviceTCPConnection {
        do {
            return try tunnel.stack.connect(port: try port(for: names))
        } catch let error as DeviceSessionError {
            throw error
        } catch {
            throw DeviceSessionError("\(error)")
        }
    }
}

// MARK: - Route, endpoint discovery, host UUID (session.py)

private enum DeviceRoute {
    static let loopback = "10.7.0.1"
    static let pairingPort: UInt16 = 49152
    static let noVPN =
        "No answer through the tunnel yet. Keep NovaForge open, "
        + "turn Mobile Data OFF and keep the Wi-Fi switch ON "
        + "(after pairing you do not need to join a Wi-Fi "
        + "network), turn the tunnel on in a loopback VPN "
        + "app (WireGuard only links on Wi-Fi), "
        + "come back to NovaForge and wait a few seconds for "
        + "the handshake. Once Linked, turn Mobile Data back ON."
    static let noRoute =
        "No connection to the device through the tunnel. "
        + "Mobile Data OFF, Wi-Fi switch ON (no Wi-Fi network "
        + "needed after pairing), loopback VPN tunnel on "
        + "(WireGuard only links on Wi-Fi), then try again."

    /// The tunnel echo decides, not Wi-Fi. Python gated on en0
    /// having an IPv4 address before even trying, which blocks
    /// the mobile-data flow for a phone with no Wi-Fi network
    /// to join: pairing is already done and the loopback tunnel
    /// may answer with Mobile Data off and only the Wi-Fi
    /// switch on. So Wi-Fi state is logged for Diagnostics and
    /// the echo is always tried; only a silent tunnel throws,
    /// with guidance for that flow.
    static func check() throws {
        if wifiJoined() == false {
            NovaLog.log("device: no Wi-Fi network joined "
                + "(no IPv4 address on en0); trying the tunnel "
                + "anyway (mobile-data flow)")
        }
        // Two tries: back in the foreground, the first can go nowhere
        // while VPN comes back.
        for attempt in 0..<2 {
            let word = "NovaForge " + CryptoMore.randomData(count: 8)
                .map { String(format: "%02x", Int($0)) }.joined()
            if DeviceSocket.udpEcho(host: loopback,
                                    data: Data(word.utf8), wait: 1.2) {
                return
            }
            NovaLog.log("device: nothing came back from \(loopback)")
            if attempt == 0 {
                Thread.sleep(forTimeInterval: 0.3)
            }
        }
        throw DeviceSessionError(noVPN, kind: .noRoute)
    }

    /// True/false for Wi-Fi (en0 IPv4), nil when unknown.
    static func wifiJoined() -> Bool? {
        var interfaces: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&interfaces) == 0, let first = interfaces else {
            return nil
        }
        defer { freeifaddrs(interfaces) }
        var sawEn0 = false
        var current: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = current {
            defer { current = entry.pointee.ifa_next }
            guard let namePointer = entry.pointee.ifa_name else { continue }
            if String(cString: namePointer) != "en0" { continue }
            sawEn0 = true
            guard let address = entry.pointee.ifa_addr,
                  address.pointee.sa_family == sa_family_t(AF_INET) else {
                continue
            }
            let sin = address.withMemoryRebound(
                to: sockaddr_in.self, capacity: 1) { $0.pointee }
            // s_addr is network order; on this little-endian device
            // the low byte is the first octet.
            let value = sin.sin_addr.s_addr
            let firstOctet = UInt8(value & 0xFF)
            let secondOctet = UInt8((value >> 8) & 0xFF)
            let linkLocal = (firstOctet == 169 && secondOctet == 254)
                || firstOctet == 127
            if value != 0 && !linkLocal {
                return true
            }
        }
        return sawEn0 ? false : nil
    }

    enum Knock {
        case answered
        case closed
        case silent
    }

    /// Does `port` answer an RPPairing handshake (the RemotePairing
    /// service)? Answered; closed (refused, or something else took
    /// it: look elsewhere); silent (nothing came back: VPN is not
    /// carrying it).
    static func knock(host: String, port: UInt16,
                      answer: TimeInterval) -> Knock {
        let socket: DeviceSocket
        do {
            socket = try DeviceSocket.connect(host: host, port: port,
                                              timeout: 3)
        } catch let error as DeviceTCPError {
            let text = error.message.lowercased()
            if text.contains("refused") || text.contains("reset") {
                return .closed
            }
            return .silent
        } catch {
            return .silent
        }
        defer { socket.close() }
        do {
            try socket.writeAll(DevicePairingControl.frame([
                "message": ["plain": ["_0": ["request": ["_0": [
                    "handshake": ["_0": [
                        "hostOptions": ["attemptPairVerify": true],
                        "wireProtocolVersion":
                            DevicePairingControl.wireVersion,
                    ]],
                ]]]]],
                "originatedBy": "host",
                "sequenceNumber": 0,
            ]))
            socket.setTimeouts(read: answer, write: answer)
            let magic = try socket.readExact(9)
            return magic == Data("RPPairing".utf8) ? .answered : .closed
        } catch {
            return .closed
        }
    }

    private static func savedPort() -> UInt16? {
        guard let text = try? String(
            contentsOf: NovaForgePaths.file("device-port"),
            encoding: .utf8),
              let value = Int(text.trimmingCharacters(
                in: .whitespacesAndNewlines)),
              value != Int(pairingPort), value > 0, value < 65536 else {
            return nil
        }
        return UInt16(value)
    }

    /// Where the RemotePairing service answers. Usually 49152, but
    /// iOS takes the first free dynamic port at boot: then the other
    /// dynamic ports are knocked on, 32 at a time, and the port found
    /// is remembered. This runs only on Wi-Fi (see `check`), where a
    /// closed port refuses at once.
    static func endpoint() throws -> (host: String, port: UInt16) {
        var first: [UInt16] = []
        if let saved = savedPort() { first.append(saved) }
        first.append(pairingPort)
        for port in first {
            switch knock(host: loopback, port: port, answer: 5) {
            case .answered:
                return (loopback, port)
            case .silent:
                throw DeviceSessionError(noRoute, kind: .noRoute)
            case .closed:
                NovaLog.log("device: port \(port) refused")
            }
        }
        NovaLog.log("device: \(pairingPort) is not the pairing service; "
                    + "knocking on the other dynamic ports")
        let started = ProcessInfo.processInfo.systemUptime
        let ports = (Int(pairingPort) + 1..<65536).filter {
            $0 != 62078 && !first.contains(UInt16($0))
        }
        var at = 0
        while at < ports.count {
            if ProcessInfo.processInfo.systemUptime - started > 90 {
                break
            }
            let chunk = Array(ports[at..<min(at + 32, ports.count)])
            at += 32
            let results = knockChunk(chunk)
            if let found = results.first(where: { $0.1 == .answered }) {
                NovaLog.log("device: the pairing service answers on "
                            + "\(found.0)")
                try? NovaForgePaths.writePrivate(
                    Data(String(found.0).utf8),
                    to: NovaForgePaths.file("device-port"))
                return (loopback, UInt16(found.0))
            }
            if results.allSatisfy({ $0.1 == .silent }) {
                throw DeviceSessionError(noRoute, kind: .noRoute)
            }
        }
        throw DeviceSessionError(
            "The device does not answer through VPN. Toggle VPN and "
            + "Wi-Fi, or restart the iPhone.")
    }

    private static func knockChunk(
        _ chunk: [Int]) -> [(Int, Knock)] {
        let lock = NSLock()
        var results: [(Int, Knock)] = []
        let group = DispatchGroup()
        let workers = DispatchQueue(label: "novaforge.device-knock",
                                    attributes: .concurrent)
        for port in chunk {
            group.enter()
            workers.async {
                let result = knock(host: loopback, port: UInt16(port),
                                   answer: 0.3)
                lock.lock()
                results.append((port, result))
                lock.unlock()
                group.leave()
            }
        }
        group.wait()
        return results
    }

    /// The host UUID every RemoteXPC handshake presents (fixed per
    /// install, persisted like the original's host-uuid file).
    static func hostUUID() -> Data {
        let url = NovaForgePaths.file("host-uuid")
        if let text = try? String(contentsOf: url, encoding: .utf8),
           let uuid = UUID(uuidString: text.trimmingCharacters(
               in: .whitespacesAndNewlines)) {
            return uuidBytes(uuid)
        }
        let uuid = UUID()
        try? NovaForgePaths.writePrivate(Data(uuid.uuidString.utf8),
                                         to: url)
        return uuidBytes(uuid)
    }

    private static func uuidBytes(_ uuid: UUID) -> Data {
        var tuple = uuid.uuid
        return withUnsafeBytes(of: &tuple) { Data($0) }
    }
}

// MARK: - RemotePairing control channel (rppairing.py)

/// Pair-verify with our saved record, then ask the device for a TCP
/// tunnel listener. Message shapes and key derivation follow the
/// original (wire version 19, one sequence counter for plain and
/// encrypted messages, the X25519 secret as TLS-PSK).
private final class DevicePairingControl {
    static let wireVersion = 19

    private let socket: DeviceSocket
    private var sequence = 0
    private var encryptedSequence: UInt64 = 0
    private var clientKey: Data?
    private var serverKey: Data?
    private(set) var psk = Data()
    private(set) var peerInfo: [String: Any]?

    private init(socket: DeviceSocket) {
        self.socket = socket
    }

    func close() {
        socket.close()
    }

    static func frame(_ envelope: [String: Any]) -> Data {
        let body = (try? JSONSerialization.data(
            withJSONObject: envelope, options: [.sortedKeys])) ?? Data()
        var out = Data("RPPairing".utf8)
        out.append(UInt8(body.count >> 8))
        out.append(UInt8(body.count & 0xFF))
        out.append(body)
        return out
    }

    private static func at(_ value: Any?, _ path: [String]) -> Any? {
        var current = value
        for key in path {
            guard let dict = current.flatMap({ Plist.asDict($0) }) else {
                return nil
            }
            current = dict[key]
        }
        return current
    }

    private func sendRaw(_ message: [String: Any]) throws {
        let envelope: [String: Any] = [
            "message": message,
            "originatedBy": "host",
            "sequenceNumber": sequence,
        ]
        sequence += 1
        try socket.writeAll(Self.frame(envelope))
    }

    private func sendPlain(_ value: [String: Any]) throws {
        try sendRaw(["plain": ["_0": value]])
    }

    private func recv() throws -> [String: Any] {
        let head = try socket.readExact(11)
        if head.prefix(9) != Data("RPPairing".utf8) {
            throw DeviceSessionError(
                "the device did not answer with RPPairing framing")
        }
        let headBytes = [UInt8](head)
        let length = Int(headBytes[9]) << 8 | Int(headBytes[10])
        let body = try socket.readExact(length)
        guard let object = try? JSONSerialization.jsonObject(with: body),
              let dict = Plist.asDict(object) else {
            throw DeviceSessionError(
                "the device answered with invalid JSON")
        }
        return dict
    }

    private func sendPairingData(_ data: Data,
                                 newSession: Bool) throws {
        try sendPlain(["event": ["_0": ["pairingData": ["_0": [
            "data": data.base64EncodedString(),
            "kind": "verifyManualPairing",
            "startNewSession": newSession,
        ]]]]])
    }

    private func recvPairingData() throws -> [UInt8: Data] {
        let reply = try recv()
        guard let text = Self.at(reply, ["message", "plain", "_0",
                                         "event", "_0", "pairingData",
                                         "_0", "data"]) as? String,
              let data = Data(base64Encoded: text) else {
            throw DeviceSessionError(
                "no pair-verify data in \(String(describing: reply).prefix(300))")
        }
        do {
            return try TLV8.decode(data)
        } catch {
            throw DeviceSessionError("\(error)")
        }
    }

    static func open(host: String, port: UInt16,
                     record: PairingRecord) throws -> DevicePairingControl {
        let socket: DeviceSocket
        do {
            socket = try DeviceSocket.connect(host: host, port: port,
                                              timeout: 8)
        } catch let error as DeviceTCPError {
            // As the original: a timeout here means the VPN is not
            // carrying the connection.
            if error.message.contains("VPN") {
                throw DeviceSessionError(DeviceRoute.noRoute,
                                         kind: .noRoute)
            }
            throw DeviceSessionError(
                "\(error.message) (is VPN connected?)")
        }
        socket.setTimeouts(read: 30, write: 30)
        let control = DevicePairingControl(socket: socket)
        do {
            try control.sendPlain(["request": ["_0": ["handshake": ["_0": [
                "hostOptions": ["attemptPairVerify": true],
                "wireProtocolVersion": wireVersion,
            ]]]]])
            let reply = try control.recv()
            if let info = Self.at(reply, ["message", "plain", "_0",
                                          "response", "_1", "handshake",
                                          "_0", "peerDeviceInfo"]) {
                control.peerInfo = Plist.asDict(info)
            }
            try control.verify(record: record)
        } catch {
            control.close()
            throw error
        }
        return control
    }

    private func verify(record: PairingRecord) throws {
        let pair = CryptoHelpers.x25519Pair()
        let publicKey = pair.publicKey
        try sendPairingData(TLV8.encode([
            (kind: TLV8.Kind.state, value: Data([1])),
            (kind: TLV8.Kind.publicKey, value: publicKey),
        ]), newSession: true)
        let m2 = try recvPairingData()
        if m2[TLV8.Kind.error] != nil {
            throw DeviceSessionError(
                "this device no longer accepts NovaForge's pairing; "
                + "pair again", kind: .notPaired)
        }
        guard let device = m2[TLV8.Kind.publicKey], device.count == 32 else {
            throw DeviceSessionError(
                "pair-verify M2 without a 32-byte key")
        }
        psk = try CryptoHelpers.x25519Shared(
            privateKey: pair.privateKey, peerPublic: device)
        let key = CryptoHelpers.hkdfSHA512(
            ikm: psk, salt: Data("Pair-Verify-Encrypt-Salt".utf8),
            info: Data("Pair-Verify-Encrypt-Info".utf8))
        let identifier = Data(record.host.identifier.utf8)
        let signature = record.host.sign(
            publicKey + identifier + device)
        let inner = TLV8.encode([
            (kind: TLV8.Kind.identifier, value: identifier),
            (kind: TLV8.Kind.signature, value: signature),
        ])
        var nonce = Data(repeating: 0, count: 4)
        nonce.append(Data("PV-Msg03".utf8))
        let sealed = try CryptoHelpers.chachaSeal(
            key: key, nonce: nonce, plaintext: inner)
        try sendPairingData(TLV8.encode([
            (kind: TLV8.Kind.state, value: Data([3])),
            (kind: TLV8.Kind.encryptedData, value: sealed),
        ]), newSession: false)
        let m4 = try recvPairingData()
        if m4[TLV8.Kind.error] != nil {
            try? sendPlain(["event": ["_0": ["pairVerifyFailed":
                                                [String: Any]()]]])
            throw DeviceSessionError(
                "this device no longer accepts NovaForge's pairing; "
                + "pair again", kind: .notPaired)
        }
        // HKDF without a salt: a zero-filled one of the hash's length.
        let zeroSalt = Data(repeating: 0, count: 64)
        clientKey = CryptoHelpers.hkdfSHA512(
            ikm: psk, salt: zeroSalt,
            info: Data("ClientEncrypt-main".utf8))
        serverKey = CryptoHelpers.hkdfSHA512(
            ikm: psk, salt: zeroSalt,
            info: Data("ServerEncrypt-main".utf8))
    }

    private func encrypted(_ request: [String: Any]) throws -> [String: Any] {
        guard let clientKey = clientKey, let serverKey = serverKey else {
            throw DeviceSessionError("not verified")
        }
        var nonce = Data()
        for i in 0..<8 {
            nonce.append(UInt8((encryptedSequence >> UInt64(8 * i)) & 0xFF))
        }
        nonce.append(Data(repeating: 0, count: 4))
        let plain = (try? JSONSerialization.data(
            withJSONObject: request, options: [.sortedKeys])) ?? Data()
        let sealed = try CryptoHelpers.chachaSeal(
            key: clientKey, nonce: nonce, plaintext: plain)
        try sendRaw(["streamEncrypted": ["_0":
                                            sealed.base64EncodedString()]])
        let reply = try recv()
        guard let text = Self.at(reply, ["message", "streamEncrypted",
                                         "_0"]) as? String,
              let data = Data(base64Encoded: text) else {
            throw DeviceSessionError(
                "no encrypted reply: \(String(describing: reply).prefix(300))")
        }
        let opened: Data
        do {
            opened = try CryptoHelpers.chachaOpen(
                key: serverKey, nonce: nonce, sealed: data)
        } catch {
            throw DeviceSessionError("cannot decrypt the device's reply")
        }
        encryptedSequence += 1
        guard let object = try? JSONSerialization.jsonObject(with: opened),
              let value = Plist.asDict(object),
              let answer = Self.at(value, ["response", "_1"]),
              let answerDict = Plist.asDict(answer) else {
            throw DeviceSessionError(
                "the device refused the request: "
                + "\(String(data: opened, encoding: .utf8) ?? "?")"
                    .prefix(300).description)
        }
        return answerDict
    }

    func createTCPListener() throws -> UInt16 {
        let reply = try encrypted(["request": ["_0": ["createListener": [
            "key": psk.base64EncodedString(),
            "transportProtocolType": "tcp",
        ]]]])
        if let port = Self.at(reply, ["createListener", "port"]) as? NSNumber,
           port.intValue > 0 && port.intValue < 65536 {
            return UInt16(port.intValue)
        }
        throw DeviceSessionError(
            "no tunnel port in \(String(describing: reply).prefix(300))")
    }
}

// MARK: - CDTunnel (session.py Tunnel)

/// Outgoing IPv6 packets waiting for the tunnel writer thread.
private final class DevicePacketQueue {
    private let condition = NSCondition()
    private var items: [Data?] = []

    func put(_ packet: Data?) {
        condition.lock()
        items.append(packet)
        condition.signal()
        condition.unlock()
    }

    func get() -> Data? {
        condition.lock()
        while items.isEmpty {
            condition.wait()
        }
        let packet = items.removeFirst()
        condition.unlock()
        return packet
    }

    func getNowait() -> (found: Bool, packet: Data?) {
        condition.lock()
        defer { condition.unlock() }
        if items.isEmpty {
            return (false, nil)
        }
        return (true, items.removeFirst())
    }
}

/// Pair-verify, createListener, TLS-PSK, CDTunnel, and our TCP stack
/// on it. Reader and writer threads move IPv6 packets between the
/// TLS connection and the stack.
private final class DeviceTunnel {
    let stack: DeviceTCPStack
    let rsdPort: UInt16
    private let control: DevicePairingControl
    private let tls: DeviceTLSConnection
    private let outgoing: DevicePacketQueue
    private let lock = NSLock()
    private var closedFlag = false
    private var deadFlag = false

    private init(control: DevicePairingControl, tls: DeviceTLSConnection,
                 stack: DeviceTCPStack, outgoing: DevicePacketQueue,
                 rsdPort: UInt16) {
        self.control = control
        self.tls = tls
        self.stack = stack
        self.outgoing = outgoing
        self.rsdPort = rsdPort
    }

    var isAlive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return !closedFlag && !deadFlag
    }

    private var isClosed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return closedFlag
    }

    static func open(record: PairingRecord) throws -> DeviceTunnel {
        let (host, pairingPort) = try DeviceRoute.endpoint()
        let control: DevicePairingControl
        do {
            control = try DevicePairingControl.open(
                host: host, port: pairingPort, record: record)
        } catch let error as DeviceSessionError {
            if error.kind == .notPaired || error.kind == .noRoute {
                throw error
            }
            throw DeviceSessionError("pair-verify: \(error.message)")
        } catch {
            throw DeviceSessionError("pair-verify: \(error)")
        }
        NovaLog.log("device: pair-verify ok")

        let port: UInt16
        do {
            port = try control.createTCPListener()
        } catch {
            control.close()
            throw DeviceSessionError("tunnel listener: \(error)")
        }

        let socket: DeviceSocket
        let tls: DeviceTLSConnection
        do {
            socket = try DeviceSocket.connect(host: host, port: port,
                                              timeout: 15)
            // Bounded while the handshake runs; cleared below, as the
            // original left the tunnel socket without a timeout.
            socket.setTimeouts(read: 30, write: 30)
            tls = try DeviceTLSConnection.connect(socket: socket,
                                                  psk: control.psk)
        } catch {
            control.close()
            throw DeviceSessionError("tunnel port \(port): \(error)")
        }
        NovaLog.log("device: TLS-PSK tunnel up on port \(port)")

        var info: [String: Any] = [:]
        var rest = Data()
        do {
            let request = Data(
                "{\"mtu\":16000,\"type\":\"clientHandshakeRequest\"}".utf8)
            var hello = Data("CDTunnel".utf8)
            hello.append(UInt8(request.count >> 8))
            hello.append(UInt8(request.count & 0xFF))
            hello.append(request)
            try tls.write(hello)
            var got = Data()
            while true {
                got.append(try tls.read())
                if got.count >= 10 {
                    if got.prefix(8) != Data("CDTunnel".utf8) {
                        throw DeviceSessionError(
                            "CDTunnel answer without its magic")
                    }
                    let bytes = [UInt8](got)
                    let length = Int(bytes[8]) << 8 | Int(bytes[9])
                    if got.count >= 10 + length {
                        let body = got.subdata(in: 10..<(10 + length))
                        guard let object = try? JSONSerialization
                            .jsonObject(with: body),
                              let dict = Plist.asDict(object) else {
                            throw DeviceSessionError(
                                "CDTunnel answer is not JSON")
                        }
                        info = dict
                        rest = got.subdata(in: (10 + length)..<got.count)
                        break
                    }
                }
            }
        } catch let error as DeviceSessionError {
            tls.close()
            control.close()
            throw DeviceSessionError("CDTunnel: \(error.message)")
        } catch {
            tls.close()
            control.close()
            throw DeviceSessionError("CDTunnel: \(error)")
        }

        let clientParameters = Plist.dict(info, "clientParameters") ?? [:]
        let clientText = Plist.string(clientParameters, "address")
        let serverText = Plist.string(info, "serverAddress")
        let client = ipv6Address(clientText)
        let server = ipv6Address(serverText)
        let rsd = Plist.int(info, "serverRSDPort")
        guard let clientAddress = client, let serverAddress = server,
              let rsdValue = rsd, rsdValue > 0, rsdValue < 65536 else {
            tls.close()
            control.close()
            throw DeviceSessionError(
                "incomplete CDTunnel answer: "
                + "\(String(describing: info).prefix(300))")
        }
        let mtu = Plist.int(clientParameters, "mtu") ?? 1280
        NovaLog.log("device: tunnel \(clientText) -> \(serverText), "
                    + "RSD port \(rsdValue), MTU \(mtu)")
        socket.setTimeouts(read: nil, write: nil)

        let outgoing = DevicePacketQueue()
        let stack = DeviceTCPStack(local: clientAddress,
                                   remote: serverAddress, mtu: mtu) {
            packet in outgoing.put(packet)
        }
        let tunnel = DeviceTunnel(control: control, tls: tls,
                                  stack: stack, outgoing: outgoing,
                                  rsdPort: UInt16(rsdValue))
        tunnel.start(rest: rest)
        return tunnel
    }

    private static func ipv6Address(_ text: String) -> Data? {
        let host = text.split(separator: "/").first.map(String.init) ?? text
        var address = in6_addr()
        let result = inet_pton(AF_INET6, host, &address)
        guard result == 1 else { return nil }
        return withUnsafeBytes(of: &address) { Data($0) }
    }

    private func start(rest: Data) {
        DispatchQueue.global(qos: .userInitiated).async { self.readLoop(rest: rest) }
        DispatchQueue.global(qos: .userInitiated).async { self.writeLoop() }
    }

    private func readLoop(rest: Data) {
        let assembler = DeviceIPv6Reassembler()
        for packet in assembler.push(rest) {
            stack.deliver(packet)
        }
        while true {
            let data: Data
            do {
                data = try tls.read()
            } catch {
                if !isClosed {
                    NovaLog.log("device: tunnel closed: \(error)")
                }
                lock.lock()
                deadFlag = true
                lock.unlock()
                stack.linkDown("the tunnel closed: \(error)")
                outgoing.put(nil)
                return
            }
            for packet in assembler.push(data) {
                stack.deliver(packet)
            }
        }
    }

    private func writeLoop() {
        while true {
            guard let first = outgoing.get() else { return }
            var batch = first
            while batch.count < 256 * 1024 {
                let next = outgoing.getNowait()
                if !next.found { break }
                guard let packet = next.packet else {
                    outgoing.put(nil)
                    break
                }
                batch.append(packet)
            }
            do {
                try tls.write(batch)
            } catch {
                return
            }
        }
    }

    /// Unblocks everything: pending stack reads/writes fail at once,
    /// and shutting the sockets down wakes the reader/writer threads
    /// and any control-channel wait.
    func close() {
        lock.lock()
        let already = closedFlag
        closedFlag = true
        lock.unlock()
        if already { return }
        stack.linkDown("connection closed")
        outgoing.put(nil)
        tls.close()
        control.close()
    }
}

// MARK: - Lockdown-style services (services.py)

/// u32 BE length + XML plist, opened with the RSDCheckin exchange.
private final class DeviceServiceConn {
    private let conn: DeviceTCPConnection

    private init(conn: DeviceTCPConnection) {
        self.conn = conn
    }

    static func open(_ snap: DeviceServiceSnapshot,
                     names: [String]) throws -> DeviceServiceConn {
        let service = DeviceServiceConn(conn: try snap.connect(names: names))
        do {
            try service.send([
                "Label": "NovaForge",
                "ProtocolVersion": "2",
                "Request": "RSDCheckin",
            ])
            let first = try service.recv()
            if Plist.string(first, "Request") != "RSDCheckin" {
                throw DeviceSessionError(
                    "unexpected RSDCheckin answer: \(first)")
            }
            let second = try service.recv()
            if let failure = second["Error"] {
                throw DeviceSessionError(
                    "the device refused \(names[0]): \(failure)")
            }
            if Plist.string(second, "Request") != "StartService" {
                throw DeviceSessionError(
                    "unexpected StartService answer: \(second)")
            }
        } catch {
            service.close()
            throw error
        }
        return service
    }

    func close() {
        conn.close()
    }

    func send(_ value: [String: Any]) throws {
        let body = Plist.serialize(value)
        if body.isEmpty {
            throw DeviceSessionError("could not encode service request")
        }
        let count = body.count
        let header: [UInt8] = [
            UInt8((count >> 24) & 0xFF),
            UInt8((count >> 16) & 0xFF),
            UInt8((count >> 8) & 0xFF),
            UInt8(count & 0xFF),
        ]
        var frame = Data(header)
        frame.append(body)
        try conn.writeAll(frame)
    }

    func recv(timeout: TimeInterval = 60) throws -> [String: Any] {
        let head = [UInt8](try conn.readExact(4, timeout: timeout))
        let length = Int(head[0]) << 24 | Int(head[1]) << 16
            | Int(head[2]) << 8 | Int(head[3])
        if length == 0 || length > 64 << 20 {
            throw DeviceSessionError("bad plist length \(length)")
        }
        let body = try conn.readExact(length, timeout: timeout)
        guard let dict = Plist.parse(body) else {
            throw DeviceSessionError(
                "service answered with a non-dictionary")
        }
        return dict
    }

    func request(_ value: [String: Any]) throws -> [String: Any] {
        try send(value)
        return try recv()
    }
}

// MARK: - AFC

private final class DeviceAFC {
    private static let magic = Data("CFA6LPAA".utf8)
    private let service: DeviceServiceConn
    private let conn: DeviceTCPConnection
    private var packet: UInt64 = 0

    private init(service: DeviceServiceConn, conn: DeviceTCPConnection) {
        self.service = service
        self.conn = conn
    }

    static func open(_ snap: DeviceServiceSnapshot) throws -> DeviceAFC {
        // AFC runs over the same connection the RSDCheckin opened;
        // the service conn and the raw conn are one socket in the
        // tunnel stack, so keep both handles on it.
        let service = try DeviceServiceConn.open(
            snap, names: DeviceServiceNames.afc)
        return DeviceAFC(service: service, conn: service.rawConnection)
    }

    func close() {
        service.close()
    }

    private func op(_ opcode: UInt64, headerPayload: Data,
                    data: Data = Data()) throws -> Data {
        let this = 40 + headerPayload.count
        var frame = Self.magic
        Self.appendLE64(&frame, UInt64(this + data.count))
        Self.appendLE64(&frame, UInt64(this))
        Self.appendLE64(&frame, packet)
        Self.appendLE64(&frame, opcode)
        frame.append(headerPayload)
        frame.append(data)
        try conn.writeAll(frame)
        packet += 1
        let head = try conn.readExact(40)
        if head.prefix(8) != Self.magic {
            throw DeviceSessionError("bad AFC reply")
        }
        let headBytes = [UInt8](head)
        let entire = Self.readLE64(headBytes, 8)
        let replyOp = Self.readLE64(headBytes, 32)
        if entire < 40 || entire > UInt64(64 << 20) {
            throw DeviceSessionError("bad AFC length \(entire)")
        }
        let body = entire > 40
            ? try conn.readExact(Int(entire) - 40) : Data()
        if replyOp == 0x01 {  // OP_STATUS
            let code = body.count >= 8
                ? Self.readLE64([UInt8](body), 0) : 0
            if code != 0 {
                throw DeviceSessionError(
                    "AFC error \(code) (operation "
                    + "0x\(String(opcode, radix: 16, uppercase: true)))")
            }
            return Data()
        }
        if replyOp == 0x02 || replyOp == 0x0E {  // OP_DATA, OP_OPEN_RESULT
            return body
        }
        throw DeviceSessionError(
            "unexpected AFC reply 0x"
            + String(replyOp, radix: 16, uppercase: true))
    }

    private static func appendLE64(_ out: inout Data, _ value: UInt64) {
        for i in 0..<8 {
            out.append(UInt8((value >> UInt64(8 * i)) & 0xFF))
        }
    }

    private static func readLE64(_ bytes: [UInt8], _ at: Int) -> UInt64 {
        var value: UInt64 = 0
        for i in 0..<8 {
            value |= UInt64(bytes[at + i]) << UInt64(8 * i)
        }
        return value
    }

    private static func pathData(_ path: String) -> Data {
        var data = Data(path.utf8)
        data.append(0)
        return data
    }

    func mkdir(_ path: String) throws {
        _ = try op(0x09, headerPayload: Self.pathData(path))
    }

    func remove(_ path: String) throws {
        _ = try op(0x08, headerPayload: Self.pathData(path))
    }

    private func fopen(_ path: String, mode: UInt64) throws -> UInt64 {
        var header = Data()
        Self.appendLE64(&header, mode)
        header.append(Self.pathData(path))
        let body = try op(0x0D, headerPayload: header)
        if body.count < 8 {
            throw DeviceSessionError("AFC open without handle")
        }
        return Self.readLE64([UInt8](body), 0)
    }

    private func fclose(_ handle: UInt64) throws {
        var header = Data()
        Self.appendLE64(&header, handle)
        _ = try op(0x14, headerPayload: header)
    }

    /// Writes `total` bytes from `handle` to `path`, 1 MiB per write
    /// (each write is a round trip to the device).
    func writeFile(path: String, handle: FileHandle, total: Int,
                   progress: (Int, Int) -> Void) throws {
        let fileHandle = try fopen(path, mode: 3)  // WRITE_TRUNCATE
        var sent = 0
        do {
            while true {
                let chunk = try handle.read(upToCount: 1 << 20) ?? Data()
                if chunk.isEmpty { break }
                var header = Data()
                Self.appendLE64(&header, fileHandle)
                _ = try op(0x10, headerPayload: header, data: chunk)
                sent += chunk.count
                progress(sent, total)
            }
        } catch {
            try? fclose(fileHandle)
            throw error
        }
        try fclose(fileHandle)
    }
}

extension DeviceServiceConn {
    /// The tunnel connection under the plist framing (AFC speaks its
    /// own binary protocol on the same connection after RSDCheckin).
    fileprivate var rawConnection: DeviceTCPConnection { conn }
}
