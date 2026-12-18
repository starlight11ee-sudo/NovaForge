import Foundation

/// Our long-term host identity and the RemotePairing record: an XML plist
/// with `public_key`, `private_key` (the 32-byte Ed25519 seed),
/// `identifier` and `alt_irk`, the layout other RemotePairing tools read
/// and import; `peer_*` keys about the paired device are added, readers
/// skip them.
/// Port of: pairing/identity.py (plus the record load/save/delete that
/// pairing/flow.py did around it).
///
/// NOTE: this Swift version has not been compiled/tested yet.

/// Constants of the pairable-host announcement and handshake.
public enum PairingConstants {
    /// The model we claim to be, in TXT records and the handshake.
    public static let model: String = "Mac17,7"
    /// RemotePairing wire version we announce and answer with.
    public static let wireVersion: Int = 26
    /// Bonjour service type of a pairable host (without ".local").
    public static let serviceType: String = "_remotepairing-pairable-host._tcp"
    /// Name shown in Settings ("Pair with NovaForge") and in TXT records.
    public static let displayName: String = "NovaForge"
}

public struct PairingIdentityError: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) {
        self.message = message
    }
    public var description: String { message }
}

/// The host identity Settings pairs with: an Ed25519 key, an identifier
/// (uppercase UUID) and a 16-byte altIRK.
public struct HostIdentity {
    /// The 32-byte Ed25519 seed (`private_key` in the record).
    public var seed: Data
    public var identifier: String
    public var altIRK: Data
    /// Ed25519 public key derived from `seed`, computed at init.
    public var publicKey: Data

    /// Throws when the seed is not 32 bytes or the altIRK is shorter
    /// than the 16 bytes SipHash needs for the auth tag.
    public init(seed: Data, identifier: String, altIRK: Data) throws {
        guard seed.count == 32 else {
            throw PairingIdentityError(
                "host identity seed must be 32 bytes, got \(seed.count)")
        }
        guard altIRK.count >= 16 else {
            throw PairingIdentityError(
                "host identity altIRK must be at least 16 bytes, got \(altIRK.count)")
        }
        self.seed = seed
        self.identifier = identifier
        self.altIRK = altIRK
        self.publicKey = try CryptoHelpers.ed25519PublicKey(seed: seed)
    }

    /// A fresh identity. Pairing makes one per run: the device keeps the
    /// identity it paired with, and one it already holds is not listed
    /// again (or opens pair-verify, which a pairable host does not
    /// answer), so reusing an identity would make pairing silently fail.
    public static func generate() throws -> HostIdentity {
        try HostIdentity(seed: CryptoMore.randomData(count: 32),
                         identifier: UUID().uuidString.uppercased(),
                         altIRK: CryptoMore.randomData(count: 16))
    }

    public func sign(_ message: Data) throws -> Data {
        guard seed.count == 32, publicKey.count == 32 else {
            throw PairingIdentityError(
                "host identity key material has wrong length")
        }
        return try CryptoHelpers.ed25519Sign(seed: seed, message: message)
    }

    /// SipHash-2-4(altIRK, identifier): the first six bytes of the
    /// little-endian result, in reverse order.
    public func authTag() -> Data {
        let tag: UInt64 = SipHash.hash24(key: altIRK,
                                         data: Data(identifier.utf8))
        var bytes: [UInt8] = [UInt8](repeating: 0, count: 8)
        var i: Int = 0
        while i < 8 {
            bytes[i] = UInt8((tag >> UInt64(8 * i)) & 0xff)
            i += 1
        }
        // bytes[5], bytes[4], ..., bytes[0]
        return Data([bytes[5], bytes[4], bytes[3],
                     bytes[2], bytes[1], bytes[0]])
    }

    /// The TXT keys a pairable host publishes, in order.
    public func txtRecords(name: String) -> [(String, String)] {
        [("name", name),
         ("identifier", identifier),
         ("authTag", authTag().base64EncodedString()),
         ("model", PairingConstants.model),
         ("flags", "1"),
         ("ver", String(PairingConstants.wireVersion)),
         ("minVer", "17")]
    }

    /// Only the RemotePairing keys (`public_key`, `private_key`,
    /// `identifier`, `alt_irk`).
    func baseDict() -> [String: Any] {
        ["public_key": publicKey,
         "private_key": seed,
         "identifier": identifier,
         "alt_irk": altIRK]
    }

    /// The identity in a record dictionary, or nil when it is missing
    /// pieces or its stored public key does not match the seed. A
    /// missing/short altIRK is replaced with a fresh one (the original
    /// replaced a missing one; a short one would crash SipHash here).
    static func from(dict: [String: Any]) -> HostIdentity? {
        guard let seed: Data = Plist.data(dict, "private_key"),
              seed.count == 32,
              let identifier: String = Plist.optString(dict, "identifier"),
              !identifier.isEmpty else {
            return nil
        }
        var altIRK: Data = Plist.data(dict, "alt_irk") ?? Data()
        if altIRK.count < 16 {
            altIRK = CryptoMore.randomData(count: 16)
        }
        guard let identity: HostIdentity = try? HostIdentity(
            seed: seed, identifier: identifier, altIRK: altIRK) else {
            return nil
        }
        if let stored: Data = Plist.data(dict, "public_key"),
           stored != identity.publicKey {
            return nil
        }
        return identity
    }
}

/// The device we paired with, as its pair-setup M5 described it. Any
/// field may be empty when the device did not send it.
public struct PairedPeer {
    public var udid: String
    public var identifier: String
    public var name: String
    public var model: String
    public var altIRK: Data
    public var publicKey: Data

    public init(udid: String = "", identifier: String = "",
                name: String = "", model: String = "",
                altIRK: Data = Data(), publicKey: Data = Data()) {
        self.udid = udid
        self.identifier = identifier
        self.name = name
        self.model = model
        self.altIRK = altIRK
        self.publicKey = publicKey
    }
}

/// Our host identity and the device it paired with (`pairing.plist` in
/// the app sandbox, written with complete file protection).
public struct PairingRecord {
    public var host: HostIdentity
    public var peer: PairedPeer

    public init(host: HostIdentity, peer: PairedPeer) {
        self.host = host
        self.peer = peer
    }

    /// Where the record lives.
    public static var fileURL: URL {
        NovaForgePaths.file("pairing.plist")
    }

    /// The saved record, or nil when there is none or it does not parse.
    public static func load() -> PairingRecord? {
        guard let data: Data = try? Data(contentsOf: fileURL) else {
            return nil
        }
        return from(data: data)
    }

    public func save() throws {
        try NovaForgePaths.writePrivate(toXML(), to: Self.fileURL)
    }

    public static func delete() {
        try? FileManager.default.removeItem(at: fileURL)
    }

    /// The full record as an XML plist: the RemotePairing keys plus the
    /// `peer_*` keys about the paired device.
    public func toXML() throws -> Data {
        var dict: [String: Any] = host.baseDict()
        dict["peer_udid"] = peer.udid
        dict["peer_identifier"] = peer.identifier
        dict["peer_name"] = peer.name
        dict["peer_model"] = peer.model
        dict["peer_alt_irk"] = peer.altIRK
        dict["peer_public_key"] = peer.publicKey
        return try Self.xml(dict)
    }

    /// Only the RemotePairing keys: what other apps import (some reject
    /// a file that looks like it holds a second, lockdown record).
    public func remoteOnlyXML() throws -> Data {
        try Self.xml(host.baseDict())
    }

    /// A record from plist data (full or remote-only), or nil when the
    /// host identity in it is missing or inconsistent.
    public static func from(data: Data) -> PairingRecord? {
        guard let dict: [String: Any] = Plist.parse(data),
              let host: HostIdentity = HostIdentity.from(dict: dict) else {
            return nil
        }
        let peer = PairedPeer(
            udid: Plist.string(dict, "peer_udid"),
            identifier: Plist.string(dict, "peer_identifier"),
            name: Plist.string(dict, "peer_name"),
            model: Plist.string(dict, "peer_model"),
            altIRK: Plist.data(dict, "peer_alt_irk") ?? Data(),
            publicKey: Plist.data(dict, "peer_public_key") ?? Data())
        return PairingRecord(host: host, peer: peer)
    }

    private static func xml(_ dict: [String: Any]) throws -> Data {
        let data: Data = Plist.serialize(dict)
        guard !data.isEmpty else {
            throw PairingIdentityError("could not serialize the pairing record")
        }
        return data
    }
}
