import Foundation

/// SRP-6a server for Apple pair-setup: 3072-bit group, SHA-512, g = 5, user "Pair-Setup".
/// Port of srp.py (Group, x_with_user, Server).
final class SRPServer {
    struct Session { let key: Data; let clientProof: Data; let serverProof: Data }
    enum SRPError: Error { case invalidPublic }

    static let user = Data("Pair-Setup".utf8)
    private static let group = Modulus(bigEndian: SRPGroups.bytes(fromHex: SRPGroups.n3072Hex))
    private static let nBytes = SRPGroups.bytes(fromHex: SRPGroups.n3072Hex)
    private static let width = 384
    private static let g: [UInt32] = [5]

    private let salt: Data
    private let v: [UInt32]
    private let b: [UInt32]
    private let bigB: [UInt32]

    private static func pad(_ limbs: [UInt32]) -> Data { Data(Modulus.bytes(limbs, count: width)) }
    private static func minimal(_ limbs: [UInt32]) -> Data { Data(Modulus.bytes(limbs)) }
    private static func limbs(_ d: Data) -> [UInt32] { Modulus.limbs(bigEndian: [UInt8](d)) }

    init(salt: Data, code: String) {
        self.salt = salt
        let gr = SRPServer.group
        // k = H(N | PAD(g)), x = H(s | H("Pair-Setup" ":" code))
        let k = SRPServer.limbs(Crypto.sha512(Data(SRPServer.nBytes), SRPServer.pad(SRPServer.g)))
        let inner = Crypto.sha512(SRPServer.user, Data(":".utf8), Data(code.utf8))
        let x = SRPServer.limbs(Crypto.sha512(salt, inner))
        let vv = gr.powMod(SRPServer.g, x)
        let kv = gr.mulMod(k, vv)
        var bb: [UInt32]
        var big: [UInt32]
        repeat {
            bb = SRPServer.limbs(Crypto.randomBytes(32))
            big = gr.addMod(kv, gr.powMod(SRPServer.g, bb))
            // Apple's side expects B to fill the whole group width.
        } while SRPServer.minimal(big).count != SRPServer.width
        v = vv; b = bb; bigB = big
    }

    func publicKey() -> Data { SRPServer.minimal(bigB) }

    func process(clientPublic: Data) throws -> Session {
        let gr = SRPServer.group
        guard clientPublic.count <= SRPServer.width else { throw SRPError.invalidPublic }
        let a = SRPServer.limbs(clientPublic)
        if gr.isZero(a) { throw SRPError.invalidPublic }
        let u = SRPServer.limbs(Crypto.sha512(SRPServer.pad(a), SRPServer.pad(bigB)))   // u = H(PAD(A) | PAD(B))
        let vu = gr.powMod(v, u)
        let s = gr.powMod(gr.mulMod(a, vu), b)
        let sMin = SRPServer.minimal(s)
        let key = Crypto.sha512(sMin)

        let hN = Crypto.sha512(Data(SRPServer.nBytes)), hg = Crypto.sha512(Data([5]))
        let xor = Data(zip(hN, hg).map { $0 ^ $1 })
        let aMin = SRPServer.minimal(a)
        let m1 = Crypto.sha512(xor, Crypto.sha512(SRPServer.user), salt, aMin, SRPServer.minimal(bigB), key)
        let m2 = Crypto.sha512(aMin, m1, key)
        return Session(key: key, clientProof: m1, serverProof: m2)
    }
}
