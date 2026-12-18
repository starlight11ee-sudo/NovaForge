import Darwin
import Foundation
import UIKit

/// Device pairing: announce NovaForge as a pairable host, wait for the
/// user to tap "Pair with NovaForge" in Settings › Privacy & Security ›
/// Developer Mode, then play the accessory (server) role of pair-setup
/// M1-M6 and save the pairing record. Also the RemotePairing client
/// (pair-verify + TCP tunnel listener) that later device sessions use.
/// Port of: pairing/announcer.py, pairing/host.py, pairing/flow.py,
/// pairing/mdns.py, pairing/netinfo.py, pairing/ways.py and
/// device/rppairing.py. The SRP server role (srp.py's `Server`, which
/// SRP.swift did not port) is implemented here on SRPGroup.pairSetup.
///
/// Announcement approach — hand-rolled mDNS, NOT Bonjour/NWListener:
/// the original is device-proven and this port keeps its shape. This
/// app has no multicast entitlement, so a send to 224.0.0.251:5353 (or
/// DNSServiceRegister / NWListener Bonjour publishing, which would
/// also need an NSBonjourServices entry this app does not declare) is
/// refused. What iOS lets through is a datagram to this device's own
/// Wi-Fi IPv4 address, to the Wi-Fi subnet broadcast address, or to
/// en0's IPv6 link-local address, port 5353: mDNSResponder, bound to
/// *:5353, receives it and takes the records while it has a question
/// of its own open (Settings' Developer Mode page asks while shown).
/// So we build the mDNS response packet ourselves (PTR/SRV/TXT/A,
/// TTL 120 s) and send it through those three "ways" every second for
/// the first 30 s and every 3 s after, with TTL-0 goodbyes at the end
/// (and a sweep at the next start for whatever a killed run left
/// announced, via live.json). No multicast entitlement and no
/// NSBonjourServices entry are needed for this; the local-network
/// permission is (NSLocalNetworkUsageDescription is already in
/// Info.plist, and the first sends happen with the app in front, where
/// iOS asks; nothing sent after 20 s is reported as a refusal).
/// netinfo.py read `ifconfig` output; here getifaddrs gives the same
/// facts directly. mdns.py's packet parser had no caller in the
/// pairing flow and is not ported.
///
/// Backgrounding — why Picture in Picture matters: the user must
/// leave NovaForge for Settings to tap "Pair with NovaForge" and
/// type the code, and iOS suspends a backgrounded app within
/// seconds. In v5.3 that is exactly what broke pairing: the
/// announcement worked (foreground), NovaForge showed in Settings,
/// but by the time the device connected and sent pair-setup M1 the
/// process was suspended, so the connection was never handled and
/// no code was ever made. The original kept running behind
/// Settings with Picture in Picture (which also showed the code);
/// v5.4 does the same natively (PairingPiP.swift: sample-buffer
/// PiP + silent-audio keep-alive, started from the Start Pairing
/// tap). The background-task assertion below remains as a second
/// line of defence, and a suspension gap is still logged if it
/// ever happens.
///
/// NOTE: this Swift version has not been compiled/tested yet.

/// A pairing failure with a message fit to show the user.
public struct PairingError: Error, CustomStringConvertible {
    public let message: String
    public let isCancelled: Bool

    public init(_ message: String, isCancelled: Bool = false) {
        self.message = message
        self.isCancelled = isCancelled
    }

    public static let cancelled: PairingError =
        PairingError("Pairing cancelled.", isCancelled: true)

    public var description: String { message }
}

/// Progress of one pairing run. Events arrive on background threads;
/// the UI must hop to the main queue before touching views.
public enum PairingEvent {
    /// Announcing; waiting for the user to tap "Pair with NovaForge"
    /// in Settings › Privacy & Security › Developer Mode. Sent again
    /// when a connection ends without pairing and we go back to
    /// waiting.
    case waiting
    /// The 6-digit code to show big, and the attempt number (1-based).
    /// Made when the device asks for it (after the tap and passcode);
    /// the user types it in Settings.
    case code(String, Int)
    /// A wrong code was typed; the value is tries left. The next try
    /// gets a new code.
    case wrongCode(Int)
    /// A connection ended mid-pairing (e.g. iOS suspended the app
    /// while the code was being typed). The announcer keeps running;
    /// tapping Pair in Settings again starts a fresh attempt and a
    /// new code is issued.
    case dropped
    /// Paired and saved; the value is the device's name (may be empty).
    case paired(String)
}

/// The saved pairing, if any.
public enum PairingStore {
    public static func currentRecord() -> PairingRecord? {
        PairingRecord.load()
    }
}

/// One pairing run. `run` announces, waits up to 10 minutes for
/// Settings to connect (3 code tries), saves the record on success
/// and returns it. A fresh host identity is made per run. `cancel`
/// stops the announcement (with goodbyes), closes the sockets and
/// makes `run` throw `PairingError.cancelled` promptly. Cancelling
/// the Swift task running `run` does not stop it; call `cancel`.
public final class PairingRunner {
    private let lock = NSLock()
    private var engine: PairingEngine?
    private var continuation: CheckedContinuation<PairingRecord, Error>?
    private var onEvent: ((PairingEvent) -> Void)?
    /// Only touched on the main queue.
    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid
    private var backgroundRenewals: Int = 0
    private var backgroundWanted: Bool = false

    public init() {}

    public func run(onEvent: @escaping (PairingEvent) -> Void)
        async throws -> PairingRecord {
        try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            if engine != nil {
                lock.unlock()
                continuation.resume(throwing: PairingError(
                    "A pairing run is already in progress."))
                return
            }
            self.continuation = continuation
            self.onEvent = onEvent
            let engine = PairingEngine(
                onEvent: onEvent,
                finish: { [weak self] result in
                    self?.finish(result)
                })
            self.engine = engine
            lock.unlock()
            backgroundWanted = true
            backgroundRenewals = 0
            // A send to a socket the device just closed must return
            // EPIPE, never kill the process with SIGPIPE. Accepted
            // sockets also get SO_NOSIGPIPE; this is belt-and-braces
            // for every other socket in the pairing path.
            signal(SIGPIPE, SIG_IGN)
            NovaLog.log("pair: SIGPIPE ignored for pairing run")
            beginBackgroundTask()
            engine.start()
        }
    }

    public func cancel() {
        lock.lock()
        let engine: PairingEngine? = self.engine
        lock.unlock()
        engine?.stop(cancelled: true)
    }

    /// The engine is fully torn down (goodbyes sent, sockets closed)
    /// when this is called. Saving happens before the paired event and
    /// before `run` returns, as in the original flow.
    private func finish(_ result: Result<PairingRecord, PairingError>) {
        lock.lock()
        let continuation: CheckedContinuation<PairingRecord, Error>? =
            self.continuation
        let onEvent: ((PairingEvent) -> Void)? = self.onEvent
        self.continuation = nil
        self.onEvent = nil
        engine = nil
        lock.unlock()
        backgroundWanted = false
        endBackgroundTask()
        NovaLog.log("pair: finish entered")
        guard let continuation = continuation else {
            NovaLog.log("pair: finish with no continuation")
            return
        }
        switch result {
        case .success(let record):
            do {
                try record.save()
            } catch {
                NovaLog.log("pair: paired but could not save: \(error)")
                continuation.resume(throwing: PairingError(
                    "Paired, but the pairing could not be saved: \(error)"))
                return
            }
            NovaLog.log("pair: record saved for \(record.peer.name)")
            onEvent?(.paired(record.peer.name))
            NovaLog.log("pair: paired event delivered, resuming")
            continuation.resume(returning: record)
            NovaLog.log("pair: finish resumed")
        case .failure(let error):
            continuation.resume(throwing: error)
        }
    }

    // A background-task assertion buys roughly 30 seconds after the
    // user switches to Settings; see the file header. It is not a
    // keep-alive and expiry is only logged.
    private func beginBackgroundTask() {
        let begin: () -> Void = { [weak self] in
            guard let self = self else { return }
            self.backgroundTask = UIApplication.shared
                .beginBackgroundTask(withName: "NovaForge pairing") {
                    [weak self] in
                    guard let self = self else { return }
                    // End synchronously here, before any logging
                    // (the log fsyncs): dispatching to the
                    // main queue can miss iOS's expiry deadline
                    // (watchdog kill) if the main runloop is busy
                    // with PiP frames.
                    if self.backgroundTask != .invalid {
                        UIApplication.shared.endBackgroundTask(
                            self.backgroundTask)
                        self.backgroundTask = .invalid
                    }
                    // Ask for another slice. iOS may refuse or cut
                    // it short, but each granted slice is more time
                    // for the user to finish typing the code. The
                    // pre-issued code + PiP/silent audio are the
                    // primary keep-alives; this is only a cushion.
                    NovaLog.log("pair: background time expired, "
                        + "bgRemaining "
                        + "\(String(format: "%.0f", UIApplication.shared.backgroundTimeRemaining))s")
                    if self.backgroundWanted
                        && self.backgroundRenewals < 10 {
                        self.backgroundRenewals += 1
                        NovaLog.log("pair: renewing background task "
                            + "(\(self.backgroundRenewals))")
                        self.beginBackgroundTask()
                    }
                }
        }
        if Thread.isMainThread {
            begin()
        } else {
            DispatchQueue.main.async(execute: begin)
        }
    }

    private func endBackgroundTask() {
        let end: () -> Void = { [weak self] in
            guard let self = self,
                  self.backgroundTask != .invalid else { return }
            UIApplication.shared.endBackgroundTask(self.backgroundTask)
            self.backgroundTask = .invalid
        }
        if Thread.isMainThread {
            end()
        } else {
            DispatchQueue.main.async(execute: end)
        }
    }
}

// MARK: - The pairing run (announcer.py + flow.py)

/// Announce, accept, pair. One loop thread owns the ways, the
/// listener and the announcement schedule; each accepted connection
/// gets its own thread for the pair-setup conversation.
private final class PairingEngine {
    private enum State {
        case starting, announcing, connected, code, wrong
        case paired, failed, stopped
    }

    private static let tries: Int = 3
    private static let waitForDevice: TimeInterval = 10 * 60
    /// The first sends happen with the app in front (the tap on Pair),
    /// where iOS asks for Local Network access; nothing sent by then
    /// means it was refused.
    private static let localNetworkWait: TimeInterval = 20
    private static let fastFor: TimeInterval = 30
    private static let interval: TimeInterval = 3
    private static let ttl: UInt32 = 120
    private static let localNetworkMessage: String =
        "This app may not use the local network: turn it on for it in "
        + "Settings › Privacy & Security › Local Network."

    private let onEvent: (PairingEvent) -> Void
    private let finish: (Result<PairingRecord, PairingError>) -> Void
    private let queue = DispatchQueue(label: "novaforge.pairing")

    private let lock = NSLock()
    private var state: State = .starting
    private var stopRequested: Bool = false
    private var cancelRequested: Bool = false
    private var finishResult: Result<PairingRecord, PairingError>?
    private var finishDelivered: Bool = false
    private var triesMade: Int = 0
    private var wrongCount: Int = 0
    /// Code shown to the user before they leave for Settings, so
    /// pairing no longer depends on PiP/notification delivery while
    /// backgrounded. Consumed by the first pair-setup that asks.
    private var currentCode: String?
    private var currentCodeUsed: Bool = false
    private var connectionFDs: Set<Int32> = []
    /// True once proof OK / M5 received: the session is seconds
    /// from paired, so nothing may shut its socket down.
    private var sessionProtected: Bool = false

    // Owned by the loop thread once start() runs.
    private var identity: HostIdentity?
    private var ways: [PairingWay] = []
    private var listenerFD: Int32 = -1
    private var announcement: PairingAnnouncement?
    private var startedAt: Date = Date()

    init(onEvent: @escaping (PairingEvent) -> Void,
         finish: @escaping (Result<PairingRecord, PairingError>) -> Void) {
        self.onEvent = onEvent
        self.finish = finish
    }

    func start() {
        queue.async { self.runLoop() }
    }

    /// Ask the loop to stop; `finish` fires after teardown (goodbyes
    /// sent, sockets closed). Shutting down live connections makes a
    /// pair-setup in progress end at once instead of at its timeout.
    func stop(cancelled: Bool) {
        lock.lock()
        if cancelled { cancelRequested = true }
        stopRequested = true
        let fds: [Int32] = Array(connectionFDs)
        lock.unlock()
        for fd in fds {
            shutdown(fd, SHUT_RDWR)
        }
    }

    private func log(_ line: String) {
        NovaLog.log("pair: \(line)")
    }

    private func currentState() -> State {
        lock.lock()
        defer { lock.unlock() }
        return state
    }

    private func setState(_ newState: State) {
        lock.lock()
        state = newState
        lock.unlock()
    }

    private var shouldStop: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopRequested
    }

    /// Record the outcome (first one wins) and stop the loop.
    private func complete(_ result: Result<PairingRecord, PairingError>) {
        lock.lock()
        if finishResult == nil {
            finishResult = result
        }
        stopRequested = true
        // After M6 the session thread closes its own fd; shutting
        // it down from here could RST the M6 frame before the
        // device reads it. Only interrupt unprotected sessions.
        let fds: [Int32] = sessionProtected
            ? [] : Array(connectionFDs)
        lock.unlock()
        for fd in fds {
            shutdown(fd, SHUT_RDWR)
        }
    }

    private func deliverFinish() {
        lock.lock()
        if finishDelivered {
            lock.unlock()
            return
        }
        finishDelivered = true
        let result: Result<PairingRecord, PairingError> = finishResult
            ?? .failure(cancelRequested ? PairingError.cancelled
                                         : PairingError("pairing stopped"))
        lock.unlock()
        finish(result)
    }

    // MARK: Setup

    private func runLoop() {
        do {
            try setUp()
        } catch let error as PairingError {
            setState(.failed)
            complete(.failure(error))
            tearDown()
            deliverFinish()
            return
        } catch {
            setState(.failed)
            complete(.failure(PairingError("\(error)")))
            tearDown()
            deliverFinish()
            return
        }
        announceLoop()
        tearDown()
        deliverFinish()
    }

    private func setUp() throws {
        sweepLeftovers()
        let net: PairingNetInfo = pairingDiscoverNet()
        guard net.wifiIP != nil else {
            throw PairingError(
                "Pairing needs Wi-Fi: join Wi-Fi and try again.")
        }
        var opened: [PairingWay] = []
        for wayID in pairingDefaultWayIDs {
            let way = PairingWay(net: net, id: wayID)
            do {
                try way.open()
                opened.append(way)
            } catch {
                log("way \(wayID) not used: \(error)")
            }
        }
        guard !opened.isEmpty else {
            throw PairingError("no way to announce on this network")
        }
        ways = opened

        let identity: HostIdentity = try HostIdentity.generate()
        self.identity = identity
        let listener: (fd: Int32, port: UInt16) = try pairingListen()
        listenerFD = listener.fd
        let label: String = "novaforge-"
            + String(identity.identifier.lowercased()
                .replacingOccurrences(of: "-", with: "").prefix(8))
            + ".local"
        let announcement = PairingAnnouncement(
            service: PairingConstants.serviceType + ".local",
            instance: identity.identifier,
            host: label,
            addresses: [net.wifiIP ?? ""],
            addresses6: [],
            port: listener.port,
            txt: identity.txtRecords(name: PairingConstants.displayName))
        self.announcement = announcement
        rememberLive(announcement)
        startedAt = Date()
        let wayNames: String = ways.map { $0.id }.joined(separator: ", ")
        log("announcing “\(PairingConstants.displayName)” on port "
            + "\(listener.port) through \(wayNames); A \(net.wifiIP ?? ""), "
            + "via \(net.wifiIface), TTL \(Self.ttl) s")
        setState(.announcing)
        onEvent(.waiting)
        // Pre-issue the code now, while the user is still looking
        // at NovaForge. The host only needs the code when pair-setup
        // M1 arrives; choosing it early means the user can note it
        // before switching to Settings, so a PiP or notification
        // failure (or iOS suspending us) cannot strand them without
        // a code. Retries after a drop/wrong code get fresh codes
        // through issueCode() as before.
        let code: String = String(
            format: "%06d", Int.random(in: 0..<1_000_000))
        lock.lock()
        triesMade = 1
        currentCode = code
        currentCodeUsed = false
        lock.unlock()
        log("pairing code ready before Settings (try 1)")
        onEvent(.code(code, 1))
    }

    // MARK: The loop

    private func announceLoop() {
        var due: Date = Date(timeIntervalSince1970: 0)
        var lastTick: Date = Date()
        while !shouldStop {
            let now: Date = Date()
            // A tick that took much longer than the poll interval
            // means iOS suspended us (the user is in Settings).
            if now.timeIntervalSince(lastTick) > 3.5 {
                log("NovaForge was suspended for "
                    + "\(Int(now.timeIntervalSince(lastTick) - 1)) s: "
                    + "nothing was announced meanwhile")
            }
            lastTick = now
            if !checkDeadlines(now: now) {
                break
            }
            if now >= due {
                sendAnnouncement(ttl: Self.ttl)
                let fast: Bool =
                    now.timeIntervalSince(startedAt) < Self.fastFor
                due = now.addingTimeInterval(fast ? 1 : Self.interval)
            }
            for way in ways {
                way.drain()
            }
            if pairingPoll(fd: listenerFD, events: Int16(POLLIN),
                           timeoutMs: 200) {
                acceptConnection()
            }
        }
    }

    /// The flow's two deadlines. False when one fired (the run is
    /// completing with that failure). The 10-minute wait applies
    /// while waiting for the device; the original only checked it in
    /// the announcing state, which after a wrong code would wait
    /// forever, so the wrong-code wait counts too.
    private func checkDeadlines(now: Date) -> Bool {
        let waited: TimeInterval = now.timeIntervalSince(startedAt)
        let state: State = currentState()
        if waited > Self.localNetworkWait && state == .announcing
            && !ways.contains(where: { $0.sent > 0 }) {
            let errors: String = ways
                .map { $0.lastError }
                .filter { !$0.isEmpty }
                .joined(separator: "; ")
            log("nothing could be sent (\(errors)): no Local Network access")
            setState(.failed)
            complete(.failure(PairingError(Self.localNetworkMessage)))
            return false
        }
        if waited > Self.waitForDevice
            && (state == .announcing || state == .wrong) {
            setState(.failed)
            complete(.failure(PairingError(
                "Settings did not connect within 10 minutes")))
            return false
        }
        return true
    }

    private func sendAnnouncement(ttl: UInt32) {
        guard let announcement = announcement else { return }
        let packet: Data = announcement.packet(ttl: ttl)
        for way in ways {
            if let error: String = way.sendPacket(packet), way.failed == 1 {
                log("way \(way.id): \(error)")
            }
        }
    }

    private func acceptConnection() {
        var storage = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let fd: Int32 = withUnsafeMutablePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                accept(listenerFD, $0, &length)
            }
        }
        guard fd >= 0 else { return }
        // The listener is non-blocking for poll(); the accepted
        // connection must be blocking (the original explicitly set
        // blocking + timeout). If O_NONBLOCK ever carried over,
        // the first recv would fail with EAGAIN and be reported as
        // a timeout before the handshake, so clear it explicitly.
        pairingSetBlocking(fd)
        pairingSetNoSigPipe(fd)
        pairingSetTimeouts(fd, seconds: 300)
        log("the device connected from \(pairingPeerAddress(storage))")
        lock.lock()
        connectionFDs.insert(fd)
        if state == .announcing || state == .wrong {
            state = .connected
        }
        lock.unlock()
        DispatchQueue.global(qos: .userInitiated).async {
            self.session(fd: fd)
        }
    }

    /// Make the setup code when the device starts pair-setup (M1),
    /// which is when Settings asks for it.
    private func issueCode() -> String {
        lock.lock()
        if let ready: String = currentCode, !currentCodeUsed {
            currentCodeUsed = true
            state = .code
            let attempt: Int = triesMade
            lock.unlock()
            log("pairing code issued to device (try \(attempt), "
                + "shown to user before Settings)")
            return ready
        }
        let code: String = String(
            format: "%06d", Int.random(in: 0..<1_000_000))
        triesMade += 1
        let attempt: Int = triesMade
        currentCode = code
        currentCodeUsed = true
        state = .code
        lock.unlock()
        log("pairing code made (try \(attempt))")
        onEvent(.code(code, attempt))
        return code
    }

    private func session(fd: Int32) {
        defer {
            lock.lock()
            connectionFDs.remove(fd)
            lock.unlock()
            Darwin.close(fd)
        }
        guard let identity = identity else { return }
        let host = PairingHostSession(
            fd: fd, identity: identity,
            name: PairingConstants.displayName,
            log: { [weak self] line in self?.log(line) },
            onProtected: { [weak self] in
                guard let self = self else { return }
                self.lock.lock()
                self.sessionProtected = true
                self.lock.unlock()
                self.log("session protected (proof OK); "
                    + "socket will not be shut down")
            })
        do {
            let peer: PairedPeer = try host.accept(
                issue: { [weak self] in self?.issueCode() ?? "000000" })
            paired(peer)
        } catch PairingHostFailure.wrongCode {
            wrongCode()
        } catch {
            if shouldStop {
                return
            }
            log("connection ended: \(error)")
            let state: State = currentState()
            if state == .connected || state == .code {
                lock.lock()
                currentCode = nil
                currentCodeUsed = false
                lock.unlock()
                setState(.announcing)
                log("connection dropped mid-pairing; still "
                    + "announcing, next tap in Settings gets a "
                    + "fresh code")
                onEvent(.dropped)
            }
        }
    }

    private func wrongCode() {
        lock.lock()
        wrongCount += 1
        let wrong: Int = wrongCount
        currentCode = nil
        currentCodeUsed = false
        state = .wrong
        lock.unlock()
        log("wrong code typed on the device; the next try gets a new one")
        onEvent(.wrongCode(max(0, Self.tries - wrong)))
        if wrong >= Self.tries {
            setState(.failed)
            complete(.failure(PairingError(
                "Pairing failed after three tries")))
        }
    }

    private func paired(_ peer: PairedPeer) {
        log("paired() entered for \(peer.name)")
        guard let identity = identity else {
            log("paired() but identity missing; cannot save record")
            complete(.failure(PairingError(
                "paired but host identity missing")))
            return
        }
        let record = PairingRecord(host: identity, peer: peer)
        let elapsed: Int = Int(Date().timeIntervalSince(startedAt))
        log("paired with \(peer.name) (\(peer.model)) in \(elapsed) s")
        setState(.paired)
        complete(.success(record))
    }

    // MARK: The end

    private func tearDown() {
        if announcement != nil {
            for _ in 0..<2 {
                sendAnnouncement(ttl: 0)
            }
        }
        for way in ways {
            way.close()
        }
        ways = []
        if listenerFD >= 0 {
            Darwin.close(listenerFD)
            listenerFD = -1
        }
        forgetLive()
        if announcement != nil {
            log("announcement withdrawn")
        }
        announcement = nil
        let state: State = currentState()
        if state != .paired && state != .failed {
            setState(.stopped)
        }
    }

    // MARK: What an earlier start left announced (live.json)

    private var liveURL: URL {
        NovaForgePaths.file("live.json")
    }

    private func rememberLive(_ announcement: PairingAnnouncement) {
        let dict: [String: Any] = [
            "service": announcement.service,
            "instance": announcement.instance,
            "host": announcement.host,
            "addresses": announcement.addresses,
            "port": Int(announcement.port),
            "txt": announcement.txt.map { [$0.0, $0.1] },
            "ways": ways.map { $0.id },
        ]
        if let data: Data = try? JSONSerialization.data(
            withJSONObject: dict, options: [.sortedKeys]) {
            try? data.write(to: liveURL, options: [.atomic])
        }
    }

    private func forgetLive() {
        try? FileManager.default.removeItem(at: liveURL)
    }

    /// Goodbyes for a name the last run left announced (the app was
    /// closed or suspended before its own goodbye).
    private func sweepLeftovers() {
        guard let data: Data = try? Data(contentsOf: liveURL) else {
            return
        }
        let dict: [String: Any] = JSONDict.parseJSON(data)
        guard let service: String = Plist.optString(dict, "service"),
              let instance: String = Plist.optString(dict, "instance"),
              let host: String = Plist.optString(dict, "host"),
              let port: Int = Plist.int(dict, "port"),
              port > 0, port < 65536 else {
            forgetLive()
            return
        }
        let addresses: [String] = pairingStringList(dict["addresses"])
        var txt: [(String, String)] = []
        if let entries: [Any] = dict["txt"] as? [Any] {
            for entry in entries {
                if let pair: [Any] = entry as? [Any], pair.count == 2,
                   let key: String = pair[0] as? String,
                   let value: String = pair[1] as? String {
                    txt.append((key, value))
                }
            }
        }
        let leftover = PairingAnnouncement(
            service: service, instance: instance, host: host,
            addresses: addresses, addresses6: [],
            port: UInt16(port), txt: txt)
        let net: PairingNetInfo = pairingDiscoverNet()
        var wayIDs: [String] = pairingStringList(dict["ways"])
        for wayID in pairingAllWayIDs where !wayIDs.contains(wayID) {
            wayIDs.append(wayID)
        }
        for wayID in wayIDs {
            let way = PairingWay(net: net, id: wayID)
            do {
                try way.open()
            } catch {
                continue
            }
            for _ in 0..<2 {
                _ = way.sendPacket(leftover.packet(ttl: 0))
            }
            way.close()
        }
        forgetLive()
        let name: String = txt.first(where: { $0.0 == "name" })?.1
            ?? instance
        log("withdrew “\(name)”, left announced by an earlier run")
    }
}

private func pairingStringList(_ value: Any?) -> [String] {
    guard let list: [Any] = value as? [Any] else { return [] }
    var out: [String] = []
    for entry in list {
        if let text: String = entry as? String {
            out.append(text)
        }
    }
    return out
}

// MARK: - Network shape (netinfo.py, via getifaddrs instead of ifconfig)

/// This device's Wi-Fi as the announcement needs it.
private struct PairingNetInfo {
    var wifiIP: String?
    var wifiBroadcast: String?
    var wifiIface: String = "en0"
    var wifiIndex: UInt32 = 0
    /// en0's IPv6 link-local address, without any zone suffix.
    var v6LinkLocal: String?
    /// en0's other IPv6 addresses.
    var v6Global: [String] = []
}

private func pairingIsLinkLocal(_ addr: String) -> Bool {
    addr.hasPrefix("169.254.") || addr.hasPrefix("127.")
}

private func pairingIPv4Value(_ addr: String) -> UInt32? {
    var raw = in_addr()
    guard inet_pton(AF_INET, addr, &raw) == 1 else { return nil }
    return UInt32(bigEndian: raw.s_addr)
}

private func pairingIPv4String(_ value: UInt32) -> String {
    "\((value >> 24) & 0xff).\((value >> 16) & 0xff)."
        + "\((value >> 8) & 0xff).\(value & 0xff)"
}

private func pairingBroadcast(addr: String, mask: String) -> String? {
    guard let a: UInt32 = pairingIPv4Value(addr),
          let m: UInt32 = pairingIPv4Value(mask) else {
        return nil
    }
    return pairingIPv4String(a | ~m)
}

/// The address the system would send from towards the local network:
/// a UDP connect sends nothing. Fallback when getifaddrs found no
/// Wi-Fi address.
private func pairingRouteAddress() -> String? {
    for target in ["192.168.1.1", "10.255.255.255", "172.16.0.1"] {
        let fd: Int32 = socket(AF_INET, SOCK_DGRAM, 0)
        if fd < 0 { continue }
        var dest = sockaddr_in()
        dest.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dest.sin_family = sa_family_t(AF_INET)
        dest.sin_port = UInt16(9).bigEndian
        dest.sin_addr = in_addr(s_addr: inet_addr(target))
        let connected: Int32 = withUnsafePointer(to: &dest) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        var local = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named: Int32 = connected == 0
            ? withUnsafeMutablePointer(to: &local) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(fd, $0, &length)
                }
            }
            : -1
        Darwin.close(fd)
        if named == 0 {
            let addr: String = pairingIPv4String(
                UInt32(bigEndian: local.sin_addr.s_addr))
            if addr != "0.0.0.0" && !pairingIsLinkLocal(addr) {
                return addr
            }
        }
    }
    return nil
}

private func pairingDiscoverNet() -> PairingNetInfo {
    var info = PairingNetInfo()
    // IFF_BROADCAST; the Darwin module does not import the IFF_* macros.
    let iffBroadcast: UInt32 = 0x2

    var head: UnsafeMutablePointer<ifaddrs>?
    if getifaddrs(&head) == 0, let first: UnsafeMutablePointer<ifaddrs> = head {
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry: UnsafeMutablePointer<ifaddrs> = cursor {
            let iface: ifaddrs = entry.pointee
            cursor = iface.ifa_next
            guard let namePointer = iface.ifa_name,
                  let addrPointer = iface.ifa_addr else {
                continue
            }
            let name: String = String(cString: namePointer)
            let family: Int32 = Int32(addrPointer.pointee.sa_family)
            if family == AF_INET {
                let sin: sockaddr_in = addrPointer.withMemoryRebound(
                    to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let addr: String = pairingIPv4String(
                    UInt32(bigEndian: sin.sin_addr.s_addr))
                if pairingIsLinkLocal(addr) { continue }
                // The VPN tunnel, cellular and loopback never carry
                // the announcement; Wi-Fi (en0) wins over other LANs.
                if name.hasPrefix("utun") || name.hasPrefix("ipsec")
                    || name.hasPrefix("pdp_ip") || name == "lo0" {
                    continue
                }
                if info.wifiIP != nil && name != "en0" { continue }
                var mask: String = "255.255.255.0"
                if let maskPointer = iface.ifa_netmask {
                    let maskSin: sockaddr_in = maskPointer
                        .withMemoryRebound(to: sockaddr_in.self,
                                           capacity: 1) { $0.pointee }
                    mask = pairingIPv4String(
                        UInt32(bigEndian: maskSin.sin_addr.s_addr))
                }
                var broadcast: String? = pairingBroadcast(
                    addr: addr, mask: mask)
                if iface.ifa_flags & iffBroadcast != 0,
                   let dstPointer = iface.ifa_dstaddr {
                    let dstSin: sockaddr_in = dstPointer
                        .withMemoryRebound(to: sockaddr_in.self,
                                           capacity: 1) { $0.pointee }
                    broadcast = pairingIPv4String(
                        UInt32(bigEndian: dstSin.sin_addr.s_addr))
                }
                info.wifiIP = addr
                info.wifiBroadcast = broadcast
                info.wifiIface = name
            } else if family == AF_INET6 && name == "en0" {
                let sin6: sockaddr_in6 = addrPointer.withMemoryRebound(
                    to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                var buffer: [CChar] = [CChar](repeating: 0, count: 46)
                var raw: in6_addr = sin6.sin6_addr
                let text: String? = inet_ntop(AF_INET6, &raw, &buffer, 46)
                    != nil
                    ? buffer.withUnsafeBufferPointer {
                        String(cString: $0.baseAddress!)
                    }
                    : nil
                guard let addr: String = text, addr != "::1" else {
                    continue
                }
                let bare: String = addr.split(separator: "%").first
                    .map { String($0) } ?? addr
                if bare.lowercased().hasPrefix("fe80") {
                    if info.v6LinkLocal == nil {
                        info.v6LinkLocal = bare
                    }
                } else {
                    info.v6Global.append(bare)
                }
            }
        }
        freeifaddrs(first)
    }

    if info.wifiIP == nil, let route: String = pairingRouteAddress(),
       !route.hasPrefix("10.7."), !route.hasPrefix("10.8.") {
        // 10.7/10.8 are tunnel addresses (WireGuard loopback /
        // VPN): announcing one means Settings dials into the
        // tunnel and never connects (seen 2026-12-18 attempt 1).
        info.wifiIP = route
        info.wifiBroadcast = pairingBroadcast(
            addr: route, mask: "255.255.255.0")
        info.wifiIface = "?"
    }
    if info.wifiIP != nil && info.wifiIface != "?" {
        info.wifiIndex = if_nametoindex(info.wifiIface)
    }
    return info
}

// MARK: - Ways to reach mDNSResponder (ways.py)

/// One way an announcement datagram gets to this device's own
/// mDNSResponder. See the file header for why these and not multicast.
private struct PairingWaySpec {
    var family6: Bool = false
    /// "wifi" | "subnet" | "v6-link" | "v6-global"
    var dest: String
    var broadcast: Bool = false
    var srcPort5353: Bool = false
    var bindIP: Bool = false
    var connect: Bool = false
    var boundIf: Bool = false
}

private let pairingWaySpecs: [(String, PairingWaySpec)] = [
    ("uni-wifi", PairingWaySpec(dest: "wifi")),
    ("uni-wifi-5353", PairingWaySpec(dest: "wifi", srcPort5353: true)),
    ("uni-wifi-srcbound", PairingWaySpec(dest: "wifi", bindIP: true)),
    ("uni-wifi-connect", PairingWaySpec(dest: "wifi", connect: true)),
    ("bc-subnet", PairingWaySpec(dest: "subnet", broadcast: true)),
    ("bc-5353", PairingWaySpec(dest: "subnet", broadcast: true,
                                srcPort5353: true)),
    ("bc-subnet-srcbound", PairingWaySpec(dest: "subnet",
                                          broadcast: true, bindIP: true)),
    ("bc-subnet-connect", PairingWaySpec(dest: "subnet",
                                         broadcast: true, connect: true)),
    ("bc-subnet-boundif", PairingWaySpec(dest: "subnet",
                                         broadcast: true, boundIf: true)),
    ("uni6", PairingWaySpec(family6: true, dest: "v6-link")),
    ("uni6-global", PairingWaySpec(family6: true, dest: "v6-global")),
]

private let pairingAllWayIDs: [String] = pairingWaySpecs.map { $0.0 }

/// What pairing announces through: one name, three independent paths,
/// so one that a network refuses does not matter.
private let pairingDefaultWayIDs: [String] = ["uni-wifi", "bc-subnet", "uni6"]

private func pairingErrnoText(_ code: Int32) -> String {
    "(\(code)) \(String(cString: strerror(code)))"
}

/// A UDP destination (always port 5353 in practice).
private enum PairingSockAddr {
    case v4(String, UInt16)
    case v6(String, UInt16, UInt32)

    func withPointer<R>(
        _ body: (UnsafePointer<sockaddr>, socklen_t) -> R
    ) -> R {
        switch self {
        case .v4(let ip, let port):
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            _ = inet_pton(AF_INET, ip, &addr.sin_addr)
            return withUnsafePointer(to: &addr) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    body($0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        case .v6(let ip, let port, let scope):
            var addr = sockaddr_in6()
            addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            addr.sin6_family = sa_family_t(AF_INET6)
            addr.sin6_port = port.bigEndian
            addr.sin6_scope_id = scope
            _ = inet_pton(AF_INET6, ip, &addr.sin6_addr)
            return withUnsafePointer(to: &addr) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    body($0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }
    }
}

private final class PairingWay {
    let id: String
    private let net: PairingNetInfo
    private let spec: PairingWaySpec
    private var fd: Int32 = -1
    private var dests: [PairingSockAddr] = []
    private(set) var sent: Int = 0
    private(set) var failed: Int = 0
    private(set) var lastError: String = ""

    init(net: PairingNetInfo, id: String) {
        self.net = net
        self.id = id
        self.spec = pairingWaySpecs.first(where: { $0.0 == id })?.1
            ?? PairingWaySpec(dest: "wifi")
    }

    private func destinations() -> [PairingSockAddr] {
        switch spec.dest {
        case "wifi":
            return net.wifiIP.map { [.v4($0, 5353)] } ?? []
        case "subnet":
            return net.wifiBroadcast.map { [.v4($0, 5353)] } ?? []
        case "v6-link":
            if let v6: String = net.v6LinkLocal, net.wifiIndex != 0 {
                return [.v6(v6, 5353, net.wifiIndex)]
            }
            return []
        default:
            return net.v6Global.map { .v6($0, 5353, 0) }
        }
    }

    /// Throws PairingError when this network gives the way no
    /// destination, or the socket setup fails.
    func open() throws {
        dests = destinations()
        guard !dests.isEmpty else {
            throw PairingError("no destination on this network")
        }
        let fd: Int32 = socket(spec.family6 ? AF_INET6 : AF_INET,
                               SOCK_DGRAM, 0)
        guard fd >= 0 else {
            throw PairingError(pairingErrnoText(errno))
        }
        self.fd = fd
        do {
            var one: Int32 = 1
            if spec.srcPort5353 {
                setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one,
                           socklen_t(MemoryLayout<Int32>.size))
                setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one,
                           socklen_t(MemoryLayout<Int32>.size))
            }
            if spec.broadcast {
                setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one,
                           socklen_t(MemoryLayout<Int32>.size))
            }
            if spec.boundIf && net.wifiIndex != 0 {
                // IP_BOUND_IF (Darwin <netinet/in.h>): send by this
                // interface only.
                var index: UInt32 = net.wifiIndex
                setsockopt(fd, IPPROTO_IP, 25, &index,
                           socklen_t(MemoryLayout<UInt32>.size))
            }
            if spec.bindIP {
                guard let ip: String = net.wifiIP else {
                    throw PairingError("no destination on this network")
                }
                try bindSocket(PairingSockAddr.v4(ip, 0))
            } else if spec.srcPort5353 {
                try bindSocket(spec.family6
                    ? PairingSockAddr.v6("::", 5353, 0)
                    : PairingSockAddr.v4("0.0.0.0", 5353))
            }
            if spec.connect, let dest: PairingSockAddr = dests.first {
                let result: Int32 = dest.withPointer { pointer, length in
                    connect(fd, pointer, length)
                }
                guard result == 0 else {
                    throw PairingError(pairingErrnoText(errno))
                }
            }
        } catch {
            close()
            throw error
        }
        pairingSetNonBlocking(fd)
    }

    private func bindSocket(_ addr: PairingSockAddr) throws {
        let result: Int32 = addr.withPointer { pointer, length in
            bind(fd, pointer, length)
        }
        guard result == 0 else {
            throw PairingError(pairingErrnoText(errno))
        }
    }

    /// Send to every destination; the first error text, or nil.
    func sendPacket(_ packet: Data) -> String? {
        guard fd >= 0 else { return "way is closed" }
        var first: String?
        for dest in dests {
            let result: Int = packet.withUnsafeBytes { raw in
                if spec.connect {
                    return send(fd, raw.baseAddress, packet.count, 0)
                }
                return dest.withPointer { pointer, length in
                    sendto(fd, raw.baseAddress, packet.count, 0,
                           pointer, length)
                }
            }
            if result >= 0 {
                sent += 1
            } else {
                failed += 1
                lastError = pairingErrnoText(errno)
                if first == nil { first = lastError }
            }
        }
        return first
    }

    /// A socket bound to 5353 also gets what others send there: read
    /// it away so the buffer never fills.
    func drain() {
        guard fd >= 0, spec.srcPort5353 else { return }
        var buffer: [UInt8] = [UInt8](repeating: 0, count: 9000)
        let capacity: Int = buffer.count
        while true {
            let received: Int = recv(fd, &buffer, capacity, 0)
            if received < 0 { return }
        }
    }

    func close() {
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }
}

// MARK: - mDNS announcement packet (mdns.py)

/// The pairable host's announcement: one response (QR, AA; id 0; no
/// questions) with PTR, SRV, TXT and A (and AAAA) records; SRV, TXT,
/// A and AAAA carry the cache-flush bit. TTL 0 is the goodbye.
private struct PairingAnnouncement {
    var service: String       // _remotepairing-pairable-host._tcp.local
    var instance: String      // the host identity's identifier
    var host: String          // <label>.local, what the SRV names
    var addresses: [String]   // IPv4 strings for A records
    var addresses6: [String]  // IPv6 strings for AAAA records
    var port: UInt16
    var txt: [(String, String)]

    var full: String { "\(instance).\(service)" }

    func packet(ttl: UInt32) -> Data {
        var txtData = Data()
        for (key, value) in txt {
            let entry: Data = Data("\(key)=\(value)".utf8).prefix(255)
            txtData.append(UInt8(entry.count))
            txtData.append(entry)
        }
        var srv = Data()
        pairingAppendBE16(&srv, 0)   // priority
        pairingAppendBE16(&srv, 0)   // weight
        pairingAppendBE16(&srv, port)
        srv.append(pairingMDNSName(host))

        var records: [Data] = [
            pairingMDNSRecord(owner: service, kind: 12,
                              rdata: pairingMDNSName(full),
                              ttl: ttl, unique: false),
            pairingMDNSRecord(owner: full, kind: 33, rdata: srv,
                              ttl: ttl, unique: true),
            pairingMDNSRecord(owner: full, kind: 16, rdata: txtData,
                              ttl: ttl, unique: true),
        ]
        for ip in addresses {
            var raw = in_addr()
            if inet_pton(AF_INET, ip, &raw) == 1 {
                var rdata = Data()
                pairingAppendBE32(&rdata, UInt32(bigEndian: raw.s_addr))
                records.append(pairingMDNSRecord(
                    owner: host, kind: 1, rdata: rdata,
                    ttl: ttl, unique: true))
            }
        }
        for ip in addresses6 {
            var raw = in6_addr()
            if inet_pton(AF_INET6, ip, &raw) == 1 {
                let rdata: Data = withUnsafeBytes(of: &raw) { Data($0) }
                records.append(pairingMDNSRecord(
                    owner: host, kind: 28, rdata: rdata,
                    ttl: ttl, unique: true))
            }
        }
        var packet = Data()
        pairingAppendBE16(&packet, 0)                    // id
        pairingAppendBE16(&packet, 0x8400)               // QR + AA
        pairingAppendBE16(&packet, 0)                    // questions
        pairingAppendBE16(&packet, UInt16(records.count))
        pairingAppendBE16(&packet, 0)                    // authority
        pairingAppendBE16(&packet, 0)                    // additional
        for record in records {
            packet.append(record)
        }
        return packet
    }
}

private func pairingMDNSName(_ name: String) -> Data {
    var out = Data()
    let trimmed: String = name.hasSuffix(".")
        ? String(name.dropLast()) : name
    for label in trimmed.split(separator: ".") {
        let raw: Data = Data(label.utf8).prefix(63)
        out.append(UInt8(raw.count))
        out.append(raw)
    }
    out.append(0)
    return out
}

private func pairingMDNSRecord(owner: String, kind: UInt16, rdata: Data,
                               ttl: UInt32, unique: Bool) -> Data {
    var out: Data = pairingMDNSName(owner)
    pairingAppendBE16(&out, kind)
    pairingAppendBE16(&out, 1 | (unique ? 0x8000 : 0))   // class IN
    pairingAppendBE32(&out, ttl)
    pairingAppendBE16(&out, UInt16(rdata.count))
    out.append(rdata)
    return out
}

private func pairingAppendBE16(_ data: inout Data, _ value: UInt16) {
    data.append(UInt8((value >> 8) & 0xff))
    data.append(UInt8(value & 0xff))
}

private func pairingAppendBE32(_ data: inout Data, _ value: UInt32) {
    data.append(UInt8((value >> 24) & 0xff))
    data.append(UInt8((value >> 16) & 0xff))
    data.append(UInt8((value >> 8) & 0xff))
    data.append(UInt8(value & 0xff))
}

// MARK: - TCP listener and socket helpers

/// A TCP listener on every address (IPv6 dual-stack when there is
/// IPv6), on a random port from 49200 to 61199.
private func pairingListen() throws -> (fd: Int32, port: UInt16) {
    var lastError: String = ""
    for _ in 0..<30 {
        let port: UInt16 = UInt16.random(in: 49200...61199)
        for family6 in [true, false] {
            let fd: Int32 = socket(family6 ? AF_INET6 : AF_INET,
                                   SOCK_STREAM, 0)
            if fd < 0 {
                lastError = pairingErrnoText(errno)
                continue
            }
            var one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one,
                       socklen_t(MemoryLayout<Int32>.size))
            if family6 {
                // IPV6_V6ONLY = 0: accept IPv4 on the same socket.
                var zero: Int32 = 0
                setsockopt(fd, IPPROTO_IPV6, 27, &zero,
                           socklen_t(MemoryLayout<Int32>.size))
            }
            let addr: PairingSockAddr = family6
                ? .v6("::", port, 0) : .v4("0.0.0.0", port)
            let bound: Int32 = addr.withPointer { pointer, length in
                bind(fd, pointer, length)
            }
            if bound != 0 || listen(fd, 4) != 0 {
                lastError = pairingErrnoText(errno)
                Darwin.close(fd)
                continue
            }
            pairingSetNonBlocking(fd)
            return (fd: fd, port: port)
        }
    }
    throw PairingError("cannot listen: \(lastError)")
}

private func pairingSetNonBlocking(_ fd: Int32) {
    let flags: Int32 = fcntl(fd, F_GETFL, 0)
    if flags >= 0 {
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
    }
}

private func pairingSetBlocking(_ fd: Int32) {
    let flags: Int32 = fcntl(fd, F_GETFL, 0)
    if flags >= 0 {
        _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
    }
}

private func pairingSetNoSigPipe(_ fd: Int32) {
    var one: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one,
               socklen_t(MemoryLayout<Int32>.size))
}

private func pairingSetTimeouts(_ fd: Int32, seconds: Int) {
    var timeout = timeval(tv_sec: seconds, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
               socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout,
               socklen_t(MemoryLayout<timeval>.size))
}

/// True when `fd` is ready for `events` within the timeout.
private func pairingPoll(fd: Int32, events: Int16, timeoutMs: Int32) -> Bool {
    var pfd = pollfd()
    pfd.fd = fd
    pfd.events = events
    let result: Int32 = poll(&pfd, 1, timeoutMs)
    return result > 0 && (pfd.revents & events) != 0
}

private func pairingPeerAddress(_ storage: sockaddr_storage) -> String {
    let family: Int32 = Int32(storage.ss_family)
    var copy: sockaddr_storage = storage
    if family == AF_INET {
        let sin: sockaddr_in = withUnsafePointer(to: &copy) { pointer in
            pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                $0.pointee
            }
        }
        return pairingIPv4String(UInt32(bigEndian: sin.sin_addr.s_addr))
    }
    if family == AF_INET6 {
        let sin6: sockaddr_in6 = withUnsafePointer(to: &copy) { pointer in
            pointer.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                $0.pointee
            }
        }
        var buffer: [CChar] = [CChar](repeating: 0, count: 46)
        var raw: in6_addr = sin6.sin6_addr
        if inet_ntop(AF_INET6, &raw, &buffer, 46) != nil {
            return buffer.withUnsafeBufferPointer {
                String(cString: $0.baseAddress!)
            }
        }
    }
    return "?"
}

private struct PairingSocketError: Error, CustomStringConvertible {
    let message: String
    var description: String { message }
}

/// Read exactly `count` bytes or throw (closed, timeout, other errno).
private func pairingReadExact(fd: Int32, count: Int) throws -> Data {
    if count == 0 { return Data() }
    var buffer: [UInt8] = [UInt8](repeating: 0, count: count)
    var offset: Int = 0
    while offset < count {
        let wanted: Int = count - offset
        let received: Int = buffer.withUnsafeMutableBufferPointer {
            (buf: inout UnsafeMutableBufferPointer<UInt8>) -> Int in
            guard let base: UnsafeMutablePointer<UInt8> = buf.baseAddress
            else { return -1 }
            return recv(fd, base + offset, wanted, 0)
        }
        if received == 0 {
            throw PairingSocketError(
                message: "the device closed the connection")
        }
        if received < 0 {
            if errno == EINTR { continue }
            if errno == EAGAIN || errno == EWOULDBLOCK {
                throw PairingSocketError(
                    message: "the device stopped answering (timeout)")
            }
            throw PairingSocketError(message: pairingErrnoText(errno))
        }
        offset += received
    }
    return Data(buffer)
}

private func pairingWriteAll(fd: Int32, data: Data,
                             label: String = "frame",
                             log: ((String) -> Void)? = nil) throws {
    log?("\(label): write start, \(data.count) bytes on fd \(fd)")
    var offset: Int = 0
    while offset < data.count {
        let remaining: Int = data.count - offset
        let sent: Int = data.withUnsafeBytes { raw -> Int in
            guard let base: UnsafeRawPointer = raw.baseAddress else {
                return -1
            }
            return send(fd, base + offset, remaining, 0)
        }
        log?("\(label): send() returned \(sent), errno \(errno), "
            + "offset \(offset)/\(data.count)")
        if sent < 0 {
            if errno == EINTR { continue }
            if errno == EAGAIN || errno == EWOULDBLOCK {
                throw PairingSocketError(
                    message: "the device stopped answering (timeout)")
            }
            throw PairingSocketError(message: pairingErrnoText(errno))
        }
        if sent == 0 {
            throw PairingSocketError(
                message: "the device closed the connection")
        }
        guard sent <= remaining else {
            throw PairingSocketError(
                message: "socket send returned too many bytes")
        }
        offset += sent
    }
    log?("\(label): write done, \(data.count) bytes")
}

/// Nested dictionary lookup: pairingNested(dict, ["a", "b"]) is
/// dict["a"]["b"], or nil when any step is missing or not a dictionary.
private func pairingNested(_ value: Any?, _ keys: [String]) -> Any? {
    var current: Any? = value
    for key in keys {
        guard let dict: [String: Any] = current.flatMap({ Plist.asDict($0) })
        else {
            return nil
        }
        current = dict[key]
    }
    return current
}

/// Compact JSON text of a value, for logs and error previews.
private func pairingJSONText(_ value: Any) -> String {
    guard JSONSerialization.isValidJSONObject(value),
          let data: Data = try? JSONSerialization.data(
            withJSONObject: value, options: [.sortedKeys]),
          let text: String = String(data: data, encoding: .utf8) else {
        return "\(value)"
    }
    return text
}

// MARK: - SRP server role (srp.py's Server, on SRP.swift's group)

/// The accessory side of pair-setup SRP: 3072-bit group, SHA-512,
/// user "Pair-Setup", the 6-digit code as password. B is regenerated
/// until it fills the whole group width, as Apple's side expects.
private final class PairingSRPServer {
    private let group: SRPGroup
    private let user: Data
    private let salt: Data
    private let verifier: BigUInt
    private let secret: BigUInt
    private let bigB: BigUInt

    init(user: Data, salt: Data, x: BigUInt) {
        let group: SRPGroup = SRPGroup.pairSetup
        self.group = group
        self.user = user
        self.salt = salt
        let verifier: BigUInt = group.g.modPow(
            exponent: x, modulus: group.n)
        self.verifier = verifier
        var candidateSecret: BigUInt = BigUInt()
        var candidateB: BigUInt = BigUInt()
        while true {
            candidateSecret = BigUInt(
                data: CryptoMore.randomData(count: 32))
            candidateB = (group.k * verifier
                + group.g.modPow(exponent: candidateSecret,
                                 modulus: group.n)) % group.n
            if candidateB.toData().count == group.length {
                break
            }
        }
        self.secret = candidateSecret
        self.bigB = candidateB
    }

    /// B as minimal big-endian bytes (full group width by construction).
    func publicKey() -> Data {
        bigB.toData()
    }

    /// The session for the client's A: S = (A * v^u mod N)^b mod N.
    func process(clientPublic: Data) throws -> SRPSession {
        let bigA: BigUInt = BigUInt(data: clientPublic)
        if bigA >= group.n || bigA % group.n == BigUInt() {
            throw PairingHostFailure.protocolError(
                "invalid SRP client public value")
        }
        let u: BigUInt = group.u(a: bigA, b: bigB)
        let base: BigUInt = (bigA * verifier.modPow(
            exponent: u, modulus: group.n)) % group.n
        let s: BigUInt = base.modPow(exponent: secret, modulus: group.n)
        let premaster: Data = s.toData()
        let key: Data = group.digest([premaster])
        let m1: Data = group.m1(user: user, salt: salt, a: bigA,
                                bBytes: bigB.toData(), key: key)
        return SRPSession(key: key,
                          clientProof: m1,
                          serverProof: group.m2(a: bigA, m1: m1, key: key),
                          premaster: premaster)
    }
}

// MARK: - The pairable host (host.py)

private enum PairingHostFailure: Error, CustomStringConvertible {
    case wrongCode
    case verifyAsked
    case rejected(String)
    case protocolError(String)

    var description: String {
        switch self {
        case .wrongCode:
            return "the code entered on the device did not match"
        case .verifyAsked:
            return "the device asked to pair-verify: it holds a pairing "
                + "with this host's identity already, so it will not "
                + "pair again"
        case .rejected(let message):
            return message
        case .protocolError(let message):
            return message
        }
    }
}

/// The side Settings dials. The device drives the conversation; we
/// answer the handshake and play the accessory (server) role of
/// pair-setup M1-M6.
///
/// Wire: each frame is "RPPairing" + u16 BE length + a JSON envelope
/// {"message": {"plain": {"_0": value}}, "originatedBy": "device",
/// "sequenceNumber": n}. Pair-setup data travels as base64 TLV8 in
/// event._0.pairingData._0.data.
private final class PairingHostSession {
    private let fd: Int32
    private let identity: HostIdentity
    private let name: String
    private let log: (String) -> Void
    private let onProtected: () -> Void
    private var sequence: Int = 0

    init(fd: Int32, identity: HostIdentity, name: String,
         log: @escaping (String) -> Void,
         onProtected: @escaping () -> Void = {}) {
        self.fd = fd
        self.identity = identity
        self.name = name
        self.log = log
        self.onProtected = onProtected
    }

    // MARK: Frames

    private func sendFrame(_ value: [String: Any],
                           label: String = "frame") throws {
        log("\(label): sendFrame start, sequence \(sequence)")
        let envelope: [String: Any] = [
            "message": ["plain": ["_0": value]],
            "originatedBy": "device",
            "sequenceNumber": sequence,
        ]
        sequence += 1
        let body: Data = try JSONSerialization.data(
            withJSONObject: envelope, options: [.sortedKeys])
        log("\(label): JSON body \(body.count) bytes")
        guard body.count <= 0xFFFF else {
            throw PairingHostFailure.protocolError("frame too large")
        }
        var frame: Data = Data("RPPairing".utf8)
        pairingAppendBE16(&frame, UInt16(body.count))
        frame.append(body)
        log("\(label): frame \(frame.count) bytes, writing")
        try pairingWriteAll(fd: fd, data: frame, label: label,
                            log: log)
        log("\(label): sendFrame done")
    }

    private func recvFrame() throws -> [String: Any] {
        let magic: Data = try pairingReadExact(fd: fd, count: 9)
        guard magic == Data("RPPairing".utf8) else {
            throw PairingHostFailure.protocolError(
                "not an RPPairing frame (first bytes "
                + "\(pairingHex(magic)))")
        }
        let lengthBytes: Data = try pairingReadExact(fd: fd, count: 2)
        let length: Int = Int(lengthBytes[0]) << 8 | Int(lengthBytes[1])
        let body: Data = try pairingReadExact(fd: fd, count: length)
        let envelope: [String: Any] = JSONDict.parseJSON(body)
        guard let value: [String: Any] = pairingNested(
            envelope, ["message", "plain", "_0"])
            .flatMap({ Plist.asDict($0) }) else {
            throw PairingHostFailure.protocolError(
                "frame without message.plain._0")
        }
        return value
    }

    private func handshake() throws {
        let request: [String: Any] = try recvFrame()
        guard let handshake: [String: Any] = pairingNested(
            request, ["request", "_0", "handshake", "_0"])
            .flatMap({ Plist.asDict($0) }) else {
            throw PairingHostFailure.protocolError(
                "expected a handshake request")
        }
        let wire: String = handshake["wireProtocolVersion"]
            .map { "\($0)" } ?? "?"
        let options: Any = handshake["hostOptions"] ?? [String: Any]()
        log("handshake: wire \(wire) options \(pairingJSONText(options))")
        if let optionsDict: [String: Any] = Plist.asDict(options),
           let attempt: Any = optionsDict["attemptPairVerify"],
           Plist.isBoolValue(attempt),
           (attempt as? NSNumber)?.boolValue == true {
            throw PairingHostFailure.verifyAsked
        }
        let deviceOptions: [String: Any] = [
            "allowsPairSetup": true,
            "allowsPinlessPairing": false,
            "allowsIncomingTunnelConnections": false,
            "allowsUpgradeOfLockdownPairings": false,
            "allowsSharingSensitiveInfo": false,
        ]
        let peerDeviceInfo: [String: Any] = [
            "udid": "",
            "deviceKVSIncludesSensitiveInfo": false,
            "identifier": identity.identifier,
            "name": name,
            "model": PairingConstants.model,
        ]
        let handshakeReply: [String: Any] = [
            "wireProtocolVersion": PairingConstants.wireVersion,
            "minimumSupportedWireProtocolVersion": 8,
            "deviceOptions": deviceOptions,
            "peerDeviceInfo": peerDeviceInfo,
        ]
        try sendFrame(["response": [
            "forRequestIdentifier": 0,
            "_1": ["handshake": ["_0": handshakeReply]],
        ]])
    }

    private func sendTLV(_ entries: [(kind: UInt8, value: Data)],
                         label: String = "TLV") throws {
        log("\(label): sendTLV entered")
        let tlv: Data = TLV8.encode(entries)
        let data: String = tlv.base64EncodedString()
        log("\(label): TLV8 \(tlv.count) bytes, base64 "
            + "\(data.count) chars")
        try sendFrame(["event": ["_0": ["pairingData": ["_0": [
            "data": data,
            "startNewSession": false,
            "kind": "setupManualPairing",
        ]]]]], label: label)
    }

    private func recvTLV(state: UInt8) throws -> [UInt8: Data] {
        let message: [String: Any] = try recvFrame()
        if let event: [String: Any] = pairingNested(message, ["event", "_0"])
            .flatMap({ Plist.asDict($0) }) {
            if let data: String = pairingNested(
                event, ["pairingData", "_0", "data"]) as? String {
                guard let raw: Data = Data(base64Encoded: data),
                      let tlv: [UInt8: Data] = try? TLV8.decode(raw) else {
                    throw PairingHostFailure.protocolError(
                        "pairing data is not base64 TLV8")
                }
                if let error: Data = tlv[TLV8.Kind.error] {
                    throw PairingHostFailure.rejected(
                        "TLV error \(pairingHex(error))")
                }
                guard tlv[TLV8.Kind.state] == Data([state]) else {
                    throw PairingHostFailure.protocolError(
                        "expected pair-setup M\(state)")
                }
                log("M\(state) received")
                return tlv
            }
            if event["pairingRejectedWithError"] != nil {
                throw PairingHostFailure.rejected(pairingJSONText(event))
            }
        }
        throw PairingHostFailure.protocolError(
            "expected pair-setup M\(state), got "
            + String(pairingJSONText(message).prefix(200)))
    }

    // MARK: The conversation

    /// Runs it all. `issue()` makes the setup code once the device
    /// starts pair-setup (M1), which is when Settings asks for it.
    func accept(issue: () -> String) throws -> PairedPeer {
        log("handshake: waiting for device")
        try handshake()
        log("handshake: answered, waiting for M1")
        _ = try recvTLV(state: 1)
        log("M1 received, issuing code to SRP server")
        return try pairSetup(code: issue())
    }

    private func pairSetup(code: String) throws -> PairedPeer {
        let salt: Data = CryptoMore.randomData(count: 16)
        let user: Data = Data("Pair-Setup".utf8)
        let x: BigUInt = srpXWithUser(
            group: SRPGroup.pairSetup, salt: salt,
            user: user, password: Data(code.utf8))
        log("SRP server: building verifier/B (3072-bit math)")
        let srpStart = Date()
        let server = PairingSRPServer(user: user, salt: salt, x: x)
        log("SRP server: ready in "
            + "\(Int(Date().timeIntervalSince(srpStart) * 1000)) ms")
        try sendTLV([
            (kind: TLV8.Kind.state, value: Data([2])),
            (kind: TLV8.Kind.salt, value: salt),
            (kind: TLV8.Kind.publicKey, value: server.publicKey()),
        ], label: "M2")
        log("M2 sent, waiting for M3 (user entering code)")

        let m3: [UInt8: Data] = try recvTLV(state: 3)
        guard let clientPublic: Data = m3[TLV8.Kind.publicKey],
              let proof: Data = m3[TLV8.Kind.proof] else {
            throw PairingHostFailure.protocolError(
                "M3 without a public key or proof")
        }
        log("M3 received: A \(clientPublic.count) bytes, "
            + "proof \(proof.count) bytes; computing SRP session")
        let processStart = Date()
        let session: SRPSession = try server.process(
            clientPublic: clientPublic)
        log("SRP session computed in "
            + "\(Int(Date().timeIntervalSince(processStart) * 1000)) ms; "
            + "checking proof")
        guard srpConstantTimeEqual(proof, session.clientProof) else {
            log("proof WRONG (code mismatch)")
            try sendTLV([
                (kind: TLV8.Kind.state, value: Data([4])),
                (kind: TLV8.Kind.error, value: Data([2])),
            ], label: "M4-error")
            throw PairingHostFailure.wrongCode
        }
        log("proof OK, sending M4")
        onProtected()
        try sendTLV([
            (kind: TLV8.Kind.state, value: Data([4])),
            (kind: TLV8.Kind.proof, value: session.serverProof),
        ], label: "M4")
        log("M4 sent, waiting for M5")

        let key: Data = CryptoHelpers.hkdfSHA512(
            ikm: session.key,
            salt: Data("Pair-Setup-Encrypt-Salt".utf8),
            info: Data("Pair-Setup-Encrypt-Info".utf8))
        let m5: [UInt8: Data] = try recvTLV(state: 5)
        guard let sealed: Data = m5[TLV8.Kind.encryptedData] else {
            throw PairingHostFailure.protocolError(
                "M5 without encrypted data")
        }
        log("M5 received: sealed \(sealed.count) bytes, decrypting")
        let plain: Data
        do {
            plain = try CryptoHelpers.chachaOpen(
                key: key, nonce: pairingNonce("PS-Msg05"), sealed: sealed)
        } catch {
            throw PairingHostFailure.protocolError("cannot decrypt M5")
        }
        let device: [UInt8: Data]
        do {
            device = try TLV8.decode(plain)
        } catch {
            throw PairingHostFailure.protocolError("M5 is not TLV8")
        }
        var info: [String: OPACKValue] = [:]
        if let infoData: Data = device[TLV8.Kind.info] {
            do {
                if case .dict(let pairs) = try OPACK.decode(infoData) {
                    for pair in pairs {
                        info[pair.key] = pair.value
                    }
                }
            } catch {
                log("M5 info is not OPACK: \(error)")
            }
        }
        func text(_ key: String) -> String {
            if case .string(let value)? = info[key] { return value }
            return ""
        }
        var peerAltIRK = Data()
        if case .data(let value)? = info["altIRK"] {
            peerAltIRK = value
        }
        let peer = PairedPeer(
            udid: text("remotepairing_udid"),
            identifier: text("accountID"),
            name: text("name"),
            model: text("model"),
            altIRK: peerAltIRK,
            publicKey: device[TLV8.Kind.publicKey] ?? Data())

        log("M5 decrypted: peer \(peer.name) \(peer.model); "
            + "signing identity for M6")
        let accessoryX: Data = CryptoHelpers.hkdfSHA512(
            ikm: session.key,
            salt: Data("Pair-Setup-Accessory-Sign-Salt".utf8),
            info: Data("Pair-Setup-Accessory-Sign-Info".utf8))
        log("M6: accessoryX derived (\(accessoryX.count) bytes)")
        let publicKey: Data = identity.publicKey
        guard publicKey.count == 32 else {
            throw PairingHostFailure.protocolError(
                "host public key is \(publicKey.count) bytes")
        }
        let signature: Data = try identity.sign(
            accessoryX + Data(identity.identifier.utf8) + publicKey)
        log("M6: identity signed (\(signature.count) bytes)")
        guard signature.count == 64 else {
            throw PairingHostFailure.protocolError(
                "identity signature is \(signature.count) bytes")
        }
        let ours: Data = OPACK.encode(.dict([
            OPACKValue.Pair(key: "altIRK", value: .data(identity.altIRK)),
            OPACKValue.Pair(key: "btAddr",
                            value: .string("11:22:33:44:55:66")),
            OPACKValue.Pair(key: "mac",
                            value: .data(Data([0x11, 0x22, 0x33,
                                               0x44, 0x55, 0x66]))),
            OPACKValue.Pair(key: "remotepairing_serial_number",
                            value: .string("AAAAAAAAAAAA")),
            OPACKValue.Pair(key: "accountID",
                            value: .string(identity.identifier)),
            OPACKValue.Pair(key: "remotepairing_udid", value: .string("")),
            OPACKValue.Pair(key: "model",
                            value: .string(PairingConstants.model)),
            OPACKValue.Pair(key: "name", value: .string(name)),
        ]))
        log("M6: OPACK info encoded (\(ours.count) bytes)")
        let m6Plain: Data = TLV8.encode([
            (kind: TLV8.Kind.identifier,
             value: Data(identity.identifier.utf8)),
            (kind: TLV8.Kind.publicKey, value: publicKey),
            (kind: TLV8.Kind.signature, value: signature),
            (kind: TLV8.Kind.info, value: ours),
        ])
        log("M6: TLV8 encoded (\(m6Plain.count) bytes)")
        let sealedM6: Data = try CryptoHelpers.chachaSeal(
            key: key, nonce: pairingNonce("PS-Msg06"), plaintext: m6Plain)
        log("M6: sealed (\(sealedM6.count) bytes); sending frame")
        try sendTLV([
            (kind: TLV8.Kind.encryptedData, value: sealedM6),
            (kind: TLV8.Kind.state, value: Data([6])),
        ], label: "M6")
        log("M6 frame sent")
        log("M6 sent: paired")
        return peer
    }
}

/// ChaCha20-Poly1305 nonce for pair-setup/verify messages: four zero
/// bytes plus the ASCII label ("PS-Msg05", "PV-Msg03", ...).
private func pairingNonce(_ label: String) -> Data {
    Data([0, 0, 0, 0]) + Data(label.utf8)
}

private func pairingHex(_ data: Data) -> String {
    var out: String = ""
    for byte in data {
        out += String(format: "%02x", Int(byte))
    }
    return out
}

// MARK: - RemotePairing client (device/rppairing.py)

/// A pair-verify / tunnel failure. `notPaired` means the device no
/// longer knows this host identity: pair again.
public struct RPPairingError: Error, CustomStringConvertible {
    public let message: String
    public let notPaired: Bool

    public init(_ message: String, notPaired: Bool = false) {
        self.message = message
        self.notPaired = notPaired
    }

    public static let notPairedError: RPPairingError = RPPairingError(
        "this device no longer accepts NovaForge's pairing; pair again",
        notPaired: true)

    public var description: String { message }
}

/// Pair-verify with our saved record, then ask the device for a TCP
/// tunnel listener. Message shapes and key derivation follow the
/// original client (wire version 19, one sequence counter for plain
/// and encrypted messages, the X25519 secret as TLS-PSK).
///
/// All calls block on socket I/O; use from a background thread, one
/// thread at a time.
public final class RPPairingControl {
    private static let wireVersion: Int = 19

    /// The device's peerDeviceInfo from the handshake, when sent.
    public private(set) var peerInfo: [String: Any]?
    /// The X25519 shared secret; the TLS-PSK for the tunnel.
    public private(set) var psk: Data = Data()

    private var fd: Int32
    private var sequence: Int = 0
    private var encryptedSequence: UInt64 = 0
    private var clientKey: Data?
    private var serverKey: Data?

    private init(fd: Int32) {
        self.fd = fd
    }

    deinit {
        close()
    }

    public func close() {
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }

    /// Connect, handshake and pair-verify. Throws RPPairingError
    /// (with `notPaired` set when the device rejects our identity).
    public static func open(host: String, port: UInt16,
                            record: PairingRecord) throws
        -> RPPairingControl {
        let fd: Int32 = try pairingConnect(host: host, port: port,
                                           timeoutSeconds: 8)
        pairingSetNoSigPipe(fd)
        var one: Int32 = 1
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one,
                   socklen_t(MemoryLayout<Int32>.size))
        pairingSetTimeouts(fd, seconds: 30)
        let control = RPPairingControl(fd: fd)
        do {
            try control.sendPlain(["request": ["_0": ["handshake": ["_0": [
                "hostOptions": ["attemptPairVerify": true],
                "wireProtocolVersion": wireVersion,
            ]]]]])
            let reply: [String: Any] = try control.recvEnvelope()
            control.peerInfo = pairingNested(
                reply,
                ["message", "plain", "_0", "response", "_1",
                 "handshake", "_0", "peerDeviceInfo"])
                .flatMap { Plist.asDict($0) }
            try control.verify(record: record)
        } catch {
            control.close()
            throw error
        }
        return control
    }

    /// Ask the device for a TCP tunnel listener; returns its port.
    public func createTCPListener() throws -> UInt16 {
        let reply: [String: Any] = try encrypted([
            "request": ["_0": ["createListener": [
                "key": psk.base64EncodedString(),
                "transportProtocolType": "tcp",
            ]]],
        ])
        guard let port: Int = pairingNested(
                reply, ["createListener", "port"])
                .flatMap({ Plist.int(["port": $0], "port") }),
              port > 0, port < 65536 else {
            throw RPPairingError(
                "no tunnel port in \(pairingJSONText(reply))")
        }
        return UInt16(port)
    }

    // MARK: Framing

    private func sendRaw(_ message: [String: Any]) throws {
        let envelope: [String: Any] = [
            "message": message,
            "originatedBy": "host",
            "sequenceNumber": sequence,
        ]
        sequence += 1
        let body: Data
        do {
            body = try JSONSerialization.data(
                withJSONObject: envelope, options: [.sortedKeys])
        } catch {
            throw RPPairingError("\(error)")
        }
        var frame: Data = Data("RPPairing".utf8)
        pairingAppendBE16(&frame, UInt16(body.count))
        frame.append(body)
        do {
            try pairingWriteAll(fd: fd, data: frame)
        } catch {
            throw RPPairingError("\(error)")
        }
    }

    private func sendPlain(_ value: [String: Any]) throws {
        try sendRaw(["plain": ["_0": value]])
    }

    private func recvEnvelope() throws -> [String: Any] {
        do {
            let head: Data = try pairingReadExact(fd: fd, count: 11)
            guard head.prefix(9) == Data("RPPairing".utf8) else {
                throw RPPairingError(
                    "the device did not answer with RPPairing framing")
            }
            let length: Int = Int(head[9]) << 8 | Int(head[10])
            let body: Data = try pairingReadExact(fd: fd, count: length)
            let envelope: [String: Any] = JSONDict.parseJSON(body)
            guard !envelope.isEmpty else {
                throw RPPairingError("the device answered with bad JSON")
            }
            return envelope
        } catch let error as RPPairingError {
            throw error
        } catch {
            throw RPPairingError("\(error)")
        }
    }

    private func sendPairingData(_ data: Data, newSession: Bool) throws {
        try sendPlain(["event": ["_0": ["pairingData": ["_0": [
            "data": data.base64EncodedString(),
            "kind": "verifyManualPairing",
            "startNewSession": newSession,
        ]]]]])
    }

    private func recvPairingData() throws -> [UInt8: Data] {
        let reply: [String: Any] = try recvEnvelope()
        guard let data: String = pairingNested(
            reply,
            ["message", "plain", "_0", "event", "_0",
             "pairingData", "_0", "data"]) as? String,
              let raw: Data = Data(base64Encoded: data),
              let tlv: [UInt8: Data] = try? TLV8.decode(raw) else {
            throw RPPairingError(
                "no pair-verify data in "
                + String(pairingJSONText(reply).prefix(300)))
        }
        return tlv
    }

    // MARK: Pair-verify

    private func verify(record: PairingRecord) throws {
        let pair: CryptoHelpers.X25519KeyPair = CryptoHelpers.x25519Pair()
        let publicKey: Data = pair.publicKey
        try sendPairingData(TLV8.encode([
            (kind: TLV8.Kind.state, value: Data([1])),
            (kind: TLV8.Kind.publicKey, value: publicKey),
        ]), newSession: true)
        let m2: [UInt8: Data] = try recvPairingData()
        if m2[TLV8.Kind.error] != nil {
            throw RPPairingError.notPairedError
        }
        guard let device: Data = m2[TLV8.Kind.publicKey],
              device.count == 32 else {
            throw RPPairingError(
                "pair-verify M2 without a 32-byte key")
        }
        do {
            psk = try CryptoHelpers.x25519Shared(
                privateKey: pair.privateKey, peerPublic: device)
        } catch {
            throw RPPairingError("\(error)")
        }
        let key: Data = CryptoHelpers.hkdfSHA512(
            ikm: psk,
            salt: Data("Pair-Verify-Encrypt-Salt".utf8),
            info: Data("Pair-Verify-Encrypt-Info".utf8))
        let identifier: Data = Data(record.host.identifier.utf8)
        let signature: Data
        do {
            signature = try record.host.sign(
                publicKey + identifier + device)
        } catch {
            throw RPPairingError("\(error)")
        }
        let inner: Data = TLV8.encode([
            (kind: TLV8.Kind.identifier, value: identifier),
            (kind: TLV8.Kind.signature, value: signature),
        ])
        let sealed: Data
        do {
            sealed = try CryptoHelpers.chachaSeal(
                key: key, nonce: pairingNonce("PV-Msg03"),
                plaintext: inner)
        } catch {
            throw RPPairingError("\(error)")
        }
        try sendPairingData(TLV8.encode([
            (kind: TLV8.Kind.state, value: Data([3])),
            (kind: TLV8.Kind.encryptedData, value: sealed),
        ]), newSession: false)
        let m4: [UInt8: Data] = try recvPairingData()
        if m4[TLV8.Kind.error] != nil {
            try? sendPlain(["event": ["_0": ["pairVerifyFailed":
                [:] as [String: Any]]]])
            throw RPPairingError.notPairedError
        }
        // HKDF without a salt: a zero-filled one of the hash's length.
        let zeroSalt: Data = Data(repeating: 0, count: 64)
        clientKey = CryptoHelpers.hkdfSHA512(
            ikm: psk, salt: zeroSalt, info: Data("ClientEncrypt-main".utf8))
        serverKey = CryptoHelpers.hkdfSHA512(
            ikm: psk, salt: zeroSalt, info: Data("ServerEncrypt-main".utf8))
    }

    // MARK: Encrypted requests

    private func encrypted(_ request: [String: Any]) throws
        -> [String: Any] {
        guard let clientKey = clientKey, let serverKey = serverKey else {
            throw RPPairingError("not verified")
        }
        var nonce = Data()
        var i: Int = 0
        while i < 8 {
            nonce.append(UInt8((encryptedSequence >> UInt64(8 * i)) & 0xff))
            i += 1
        }
        nonce.append(Data(repeating: 0, count: 4))
        let plain: Data
        do {
            plain = try JSONSerialization.data(
                withJSONObject: request, options: [.sortedKeys])
        } catch {
            throw RPPairingError("\(error)")
        }
        let sealed: Data
        do {
            sealed = try CryptoHelpers.chachaSeal(
                key: clientKey, nonce: nonce, plaintext: plain)
        } catch {
            throw RPPairingError("\(error)")
        }
        try sendRaw(["streamEncrypted": ["_0":
            sealed.base64EncodedString()]])
        let reply: [String: Any] = try recvEnvelope()
        guard let data: String = pairingNested(
            reply, ["message", "streamEncrypted", "_0"]) as? String,
              let raw: Data = Data(base64Encoded: data) else {
            throw RPPairingError(
                "no encrypted reply: "
                + String(pairingJSONText(reply).prefix(300)))
        }
        let opened: Data
        do {
            opened = try CryptoHelpers.chachaOpen(
                key: serverKey, nonce: nonce, sealed: raw)
        } catch {
            throw RPPairingError("cannot decrypt the device's reply")
        }
        encryptedSequence += 1
        let value: [String: Any] = JSONDict.parseJSON(opened)
        guard let answer: [String: Any] = pairingNested(
            value, ["response", "_1"]).flatMap({ Plist.asDict($0) }) else {
            throw RPPairingError(
                "the device refused the request: "
                + String(pairingJSONText(value).prefix(300)))
        }
        return answer
    }
}

/// TCP connect with a timeout (getaddrinfo + nonblocking connect),
/// with the original's error wording for the tunnel peer.
private func pairingConnect(host: String, port: UInt16,
                            timeoutSeconds: Int) throws -> Int32 {
    var hints = addrinfo()
    hints.ai_family = AF_UNSPEC
    hints.ai_socktype = SOCK_STREAM
    var result: UnsafeMutablePointer<addrinfo>?
    let status: Int32 = getaddrinfo(host, String(port), &hints, &result)
    guard status == 0, let first: UnsafeMutablePointer<addrinfo> = result
    else {
        let reason: String = status != 0
            ? String(cString: gai_strerror(status)) : "no address"
        throw RPPairingError("\(host):\(port): \(reason) (is VPN connected?)")
    }
    defer { freeaddrinfo(first) }

    var lastError: String = ""
    var timedOut: Bool = false
    var cursor: UnsafeMutablePointer<addrinfo>? = first
    while let entry: UnsafeMutablePointer<addrinfo> = cursor {
        let info: addrinfo = entry.pointee
        cursor = info.ai_next
        let fd: Int32 = socket(info.ai_family, info.ai_socktype,
                               info.ai_protocol)
        if fd < 0 {
            lastError = pairingErrnoText(errno)
            continue
        }
        pairingSetNonBlocking(fd)
        var connected: Bool = false
        if connect(fd, info.ai_addr, info.ai_addrlen) == 0 {
            connected = true
        } else if errno == EINPROGRESS {
            if pairingPoll(fd: fd, events: Int16(POLLOUT),
                           timeoutMs: Int32(timeoutSeconds * 1000)) {
                var socketError: Int32 = 0
                var length = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &length)
                if socketError == 0 {
                    connected = true
                } else {
                    lastError = pairingErrnoText(socketError)
                }
            } else {
                timedOut = true
            }
        } else {
            lastError = pairingErrnoText(errno)
        }
        if connected {
            let flags: Int32 = fcntl(fd, F_GETFL, 0)
            if flags >= 0 {
                _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
            }
            return fd
        }
        Darwin.close(fd)
    }
    if timedOut {
        throw RPPairingError(
            "\(host):\(port) did not answer (is VPN connected?)")
    }
    throw RPPairingError(
        "\(host):\(port): \(lastError) (is VPN connected?)")
}
