import Foundation

/// SRP-6a client for GrandSlam: 2048-bit group, SHA-256, g = 2, g padded in M1, x without the user name.
/// Port of srp.py (Group GRANDSLAM, Client, x_without_user); the math was checked against it.
final class SRPClient {
    struct Session { let key: Data; let clientProof: Data; let serverProof: Data; let premaster: Data }
    enum SRPError: Error { case invalidServerPublic }

    private static let nBytes = SRPGroups.bytes(fromHex: SRPGroups.n2048Hex)
    private static let group = Modulus(bigEndian: nBytes)
    private static let width = 256
    private static let g: [UInt32] = [2]

    private let a: [UInt32]
    private let bigA: [UInt32]

    private static func pad(_ l: [UInt32]) -> Data { Data(Modulus.bytes(l, count: width)) }
    private static func minimal(_ l: [UInt32]) -> Data { Data(Modulus.bytes(l)) }
    private static func limbs(_ d: Data) -> [UInt32] { Modulus.limbs(bigEndian: [UInt8](d)) }

    init() {
        var aa: [UInt32], big: [UInt32]
        repeat {
            aa = SRPClient.limbs(Crypto.randomBytes(32))
            big = SRPClient.group.powMod(SRPClient.g, aa)
        } while SRPClient.minimal(big).count != SRPClient.width   // full-width A: padded and unpadded hashing agree
        a = aa; bigA = big
    }

    func publicKey() -> Data { SRPClient.minimal(bigA) }

    /// x = H(s | H(":" | P)) with P the PBKDF2 result.
    static func xWithoutUser(salt: Data, derived: Data) -> [UInt32] {
        limbs(Crypto.sha256(salt, Crypto.sha256(Data(":".utf8), derived)))
    }

    func process(user: Data, salt: Data, serverPublic: Data, x: [UInt32]) throws -> Session {
        let gr = SRPClient.group
        guard serverPublic.count <= SRPClient.width else { throw SRPError.invalidServerPublic }
        let b = SRPClient.limbs(serverPublic)
        if gr.isZero(b) { throw SRPError.invalidServerPublic }

        let k = SRPClient.limbs(Crypto.sha256(Data(SRPClient.nBytes), SRPClient.pad(SRPClient.g)))
        let u = SRPClient.limbs(Crypto.sha256(SRPClient.pad(bigA), SRPClient.pad(gr.fit(b))))
        let kv = gr.mulMod(k, gr.powMod(SRPClient.g, x))
        let base = gr.addMod(b, gr.negate(kv))                       // (B - k·g^x) mod N
        let exponent = Modulus.addPlain(a, Modulus.mulPlain(u, x))   // a + u·x
        let s = gr.powMod(base, exponent)

        let premaster = SRPClient.minimal(s)
        let key = Crypto.sha256(premaster)
        let hN = Crypto.sha256(Data(SRPClient.nBytes)), hg = Crypto.sha256(SRPClient.pad(SRPClient.g))
        let xor = Data(zip(hN, hg).map { $0 ^ $1 })
        let aMin = SRPClient.minimal(bigA)
        let m1 = Crypto.sha256(xor, Crypto.sha256(user), salt, aMin, serverPublic, key)
        let m2 = Crypto.sha256(aMin, m1, key)
        return Session(key: key, clientProof: m1, serverProof: m2, premaster: premaster)
    }
}
