import Foundation
import Darwin

enum PairError: Error, LocalizedError {
    case closed, protocolError(String), wrongCode, rejected(String), verifyAsked
    var errorDescription: String? {
        switch self {
        case .closed: return "the device closed the connection"
        case .protocolError(let s): return s
        case .wrongCode: return "the code entered on the device did not match"
        case .rejected(let s): return "pairing rejected: \(s)"
        case .verifyAsked: return "the device already holds a pairing with this host identity"
        }
    }
}

/// The side Settings › Privacy & Security › Developer Mode › "Pair with …" dials. The device drives;
/// we answer the handshake and play the accessory role of pair-setup M1–M6. Port of pairing/host.py.
///
/// Frame: "RPPairing" + u16 BE length + JSON {"message":{"plain":{"_0":value}},"originatedBy":"device","sequenceNumber":n}.
final class PairableHost {
    private let fd: Int32
    private let identity: HostIdentity
    private let name: String
    private let log: (String) -> Void
    private var sequence = 0

    init(fd: Int32, identity: HostIdentity, name: String, log: @escaping (String) -> Void) {
        self.fd = fd; self.identity = identity; self.name = name; self.log = log
    }

    // MARK: frames

    private func readExact(_ n: Int) throws -> Data {
        var buf = [UInt8](repeating: 0, count: n); var got = 0
        while got < n {
            let r = buf.withUnsafeMutableBytes { recv(fd, $0.baseAddress! + got, n - got, 0) }
            if r <= 0 { throw PairError.closed }
            got += r
        }
        return Data(buf)
    }

    private func writeAll(_ d: Data) throws {
        var off = 0
        try d.withUnsafeBytes { raw in
            while off < d.count {
                let r = send(fd, raw.baseAddress! + off, d.count - off, 0)
                if r <= 0 { throw PairError.closed }
                off += r
            }
        }
    }

    private func sendValue(_ value: Any) throws {
        let envelope: [String: Any] = ["message": ["plain": ["_0": value]], "originatedBy": "device", "sequenceNumber": sequence]
        sequence += 1
        let body = try JSONSerialization.data(withJSONObject: envelope, options: [.sortedKeys, .withoutEscapingSlashes])
        guard body.count <= 0xFFFF else { throw PairError.protocolError("frame too large") }
        try writeAll(Data("RPPairing".utf8) + Data([UInt8(body.count >> 8), UInt8(body.count & 0xFF)]) + body)
    }

    private func recvValue() throws -> Any {
        let magic = try readExact(9)
        guard magic == Data("RPPairing".utf8) else { throw PairError.protocolError("not an RPPairing frame") }
        let lenData = try readExact(2)
        let lenBytes = [UInt8](lenData)
        let body = try readExact(Int(lenBytes[0]) << 8 | Int(lenBytes[1]))
        guard let obj = try? JSONSerialization.jsonObject(with: body),
              let env = obj as? [String: Any], let msg = env["message"] as? [String: Any],
              let plain = msg["plain"] as? [String: Any], let v = plain["_0"] else {
            throw PairError.protocolError("frame without message.plain._0")
        }
        return v
    }

    private func dig(_ v: Any?, _ keys: String...) -> Any? {
        var cur = v
        for k in keys { cur = (cur as? [String: Any])?[k] }
        return cur
    }

    // MARK: handshake and TLV

    private func handshake() throws {
        let request = try recvValue()
        guard let hs = dig(request, "request", "_0", "handshake", "_0") as? [String: Any] else {
            throw PairError.protocolError("expected a handshake request")
        }
        log("handshake: wire \(hs["wireProtocolVersion"] ?? "?")")
        if (dig(hs, "hostOptions", "attemptPairVerify") as? Bool) == true { throw PairError.verifyAsked }
        let deviceOptions: [String: Any] = [
            "allowsPairSetup": true, "allowsPinlessPairing": false, "allowsIncomingTunnelConnections": false,
            "allowsUpgradeOfLockdownPairings": false, "allowsSharingSensitiveInfo": false]
        let peerInfo: [String: Any] = [
            "udid": "", "deviceKVSIncludesSensitiveInfo": false,
            "identifier": identity.identifier, "name": name, "model": HostIdentity.model]
        let body: [String: Any] = [
            "wireProtocolVersion": HostIdentity.wireVersion,
            "minimumSupportedWireProtocolVersion": 8,
            "deviceOptions": deviceOptions, "peerDeviceInfo": peerInfo]
        let handshakeValue: [String: Any] = ["handshake": ["_0": body]]
        let response: [String: Any] = ["forRequestIdentifier": 0, "_1": handshakeValue]
        try sendValue(["response": response])
    }

    private func sendTLV(_ entries: [(UInt8, Data)]) throws {
        let inner: [String: Any] = ["data": TLV8.encode(entries).base64EncodedString(),
                                    "startNewSession": false, "kind": "setupManualPairing"]
        let event: [String: Any] = ["pairingData": ["_0": inner]]
        try sendValue(["event": ["_0": event]])
    }

    private func recvTLV(state: UInt8) throws -> [UInt8: Data] {
        let message = try recvValue()
        if let event = dig(message, "event", "_0") as? [String: Any] {
            if let b64 = dig(event, "pairingData", "_0", "data") as? String {
                guard let raw = Data(base64Encoded: b64), let tlv = try? TLV8.decode(raw) else {
                    throw PairError.protocolError("pairing data is not base64 TLV8")
                }
                if let e = tlv[TLV8.Kind.error] { throw PairError.rejected("TLV error \(e.map { String(format: "%02x", $0) }.joined())") }
                guard tlv[TLV8.Kind.state] == Data([state]) else { throw PairError.protocolError("expected pair-setup M\(state)") }
                log("M\(state) received")
                return tlv
            }
            if event["pairingRejectedWithError"] != nil { throw PairError.rejected("device rejected pairing") }
        }
        throw PairError.protocolError("expected pair-setup M\(state)")
    }

    // MARK: the conversation

    /// `next` hands out the setup code (and its prepared SRP state) once the device starts pair-setup (M1).
    func accept(next: () -> (String, Data, SRPServer)) throws -> Peer {
        try handshake()
        log("handshake done")
        _ = try recvTLV(state: 1)
        let (_, salt, server) = next()
        return try pairSetup(salt: salt, server: server)
    }

    private func pairSetup(salt: Data, server: SRPServer) throws -> Peer {
        try sendTLV([(TLV8.Kind.state, Data([2])), (TLV8.Kind.salt, salt), (TLV8.Kind.publicKey, server.publicKey())])
        log("M2 sent")

        let m3 = try recvTLV(state: 3)
        guard let a = m3[TLV8.Kind.publicKey], let proof = m3[TLV8.Kind.proof] else {
            throw PairError.protocolError("M3 without a public key or proof")
        }
        let session: SRPServer.Session
        do { session = try server.process(clientPublic: a) } catch { throw PairError.protocolError("invalid SRP public value") }
        guard Crypto.constantTimeEqual(proof, session.clientProof) else {
            try? sendTLV([(TLV8.Kind.state, Data([4])), (TLV8.Kind.error, Data([2]))])
            throw PairError.wrongCode
        }
        try sendTLV([(TLV8.Kind.state, Data([4])), (TLV8.Kind.proof, session.serverProof)])

        let key = Crypto.hkdfSHA512(ikm: session.key, salt: Data("Pair-Setup-Encrypt-Salt".utf8), info: Data("Pair-Setup-Encrypt-Info".utf8))
        let m5 = try recvTLV(state: 5)
        guard let enc = m5[TLV8.Kind.encryptedData] else { throw PairError.protocolError("M5 without encrypted data") }
        let plain: Data
        do { plain = try Crypto.chachaOpen(key: key, nonce: Data([0, 0, 0, 0]) + Data("PS-Msg05".utf8), sealed: enc) }
        catch { throw PairError.protocolError("cannot decrypt M5") }
        let device = (try? TLV8.decode(plain)) ?? [:]
        var info: OPACK?
        if let i = device[TLV8.Kind.info] {
            do { info = try OPACKCoder.decode(i) } catch { log("M5 info is not OPACK: \(error)") }
        }
        func text(_ k: String) -> String { info?[k]?.string ?? "" }
        let peer = Peer(udid: text("remotepairing_udid"), identifier: text("accountID"), name: text("name"), model: text("model"),
                        altIRK: info?["altIRK"]?.bytes ?? Data(), publicKey: device[TLV8.Kind.publicKey] ?? Data())

        let accessoryX = Crypto.hkdfSHA512(ikm: session.key, salt: Data("Pair-Setup-Accessory-Sign-Salt".utf8),
                                            info: Data("Pair-Setup-Accessory-Sign-Info".utf8))
        let pub = identity.publicKey
        let signature = identity.sign(accessoryX + Data(identity.identifier.utf8) + pub)
        let ours = OPACKCoder.encode(.dict([
            ("altIRK", .data(identity.altIRK)), ("btAddr", .str("11:22:33:44:55:66")),
            ("mac", .data(Data([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]))),
            ("remotepairing_serial_number", .str("AAAAAAAAAAAA")),
            ("accountID", .str(identity.identifier)), ("remotepairing_udid", .str("")),
            ("model", .str(HostIdentity.model)), ("name", .str(name))]))
        let m6 = TLV8.encode([(TLV8.Kind.identifier, Data(identity.identifier.utf8)), (TLV8.Kind.publicKey, pub),
                              (TLV8.Kind.signature, signature), (TLV8.Kind.info, ours)])
        let sealed = try Crypto.chachaSeal(key: key, nonce: Data([0, 0, 0, 0]) + Data("PS-Msg06".utf8), plain: m6)
        try sendTLV([(TLV8.Kind.encryptedData, sealed), (TLV8.Kind.state, Data([6]))])
        log("M6 sent: paired")
        return peer
    }
}
