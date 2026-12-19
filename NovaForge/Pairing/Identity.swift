import Foundation

/// Our long-term host identity and the pairing record (pairing.plist, same layout as identity.py:
/// public_key, private_key (32-byte Ed25519 seed), identifier, alt_irk, plus peer_* keys).
struct HostIdentity {
    static let model = "Mac17,7"
    static let wireVersion = 26
    static let serviceType = "_remotepairing-pairable-host._tcp"

    let seed: Data
    let identifier: String
    let altIRK: Data

    static func generate() -> HostIdentity {
        HostIdentity(seed: Crypto.randomBytes(32), identifier: UUID().uuidString.uppercased(), altIRK: Crypto.randomBytes(16))
    }

    var publicKey: Data { Crypto.ed25519Public(seed: seed) }
    func sign(_ message: Data) -> Data { Crypto.ed25519Sign(seed: seed, message: message) }

    /// SipHash-2-4(altIRK, identifier): first six bytes of the little-endian result, in reverse order.
    var authTag: Data {
        let h = SipHash.hash24(key: [UInt8](altIRK), data: [UInt8](identifier.utf8))
        let le = (0..<8).map { UInt8((h >> UInt64(8 * $0)) & 0xFF) }
        return Data((0..<6).map { le[5 - $0] })
    }

    func txt(name: String) -> [[String]] {
        [["name", name], ["identifier", identifier], ["authTag", authTag.base64EncodedString()],
         ["model", HostIdentity.model], ["flags", "1"], ["ver", String(HostIdentity.wireVersion)], ["minVer", "17"]]
    }

    var baseDict: [String: Any] {
        ["public_key": publicKey, "private_key": seed, "identifier": identifier, "alt_irk": altIRK]
    }
}

struct Peer {
    var udid = "", identifier = "", name = "", model = ""
    var altIRK = Data(), publicKey = Data()
}

struct PairingRecord {
    let host: HostIdentity
    let peer: Peer

    func xml() throws -> Data {
        var d = host.baseDict
        d["peer_udid"] = peer.udid; d["peer_identifier"] = peer.identifier
        d["peer_name"] = peer.name; d["peer_model"] = peer.model
        d["peer_alt_irk"] = peer.altIRK; d["peer_public_key"] = peer.publicKey
        return try PropertyListSerialization.data(fromPropertyList: d, format: .xml, options: 0)
    }

    static func load(_ data: Data) -> PairingRecord? {
        guard let d = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any],
              let seed = d["private_key"] as? Data, seed.count == 32, let id = d["identifier"] as? String else { return nil }
        let host = HostIdentity(seed: seed, identifier: id, altIRK: (d["alt_irk"] as? Data) ?? Crypto.randomBytes(16))
        if let pub = d["public_key"] as? Data, pub != host.publicKey { return nil }
        func text(_ k: String) -> String { (d[k] as? String) ?? "" }
        func raw(_ k: String) -> Data { (d[k] as? Data) ?? Data() }
        let peer = Peer(udid: text("peer_udid"), identifier: text("peer_identifier"), name: text("peer_name"),
                        model: text("peer_model"), altIRK: raw("peer_alt_irk"), publicKey: raw("peer_public_key"))
        return PairingRecord(host: host, peer: peer)
    }

    static var fileURL: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("pairing.plist")
    }
}
