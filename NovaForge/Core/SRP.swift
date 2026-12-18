import CryptoKit
import Foundation

/// SRP-6a client (RFC 5054 groups), a faithful port of the original
/// srp.py client side:
/// * GrandSlam sign-in: 2048-bit group, SHA-256, g = 2;
/// * pair-setup: 3072-bit group, SHA-512, g = 5 (client role here; the
///   original server role is not ported).
///
/// Conventions, exactly as the original:
/// k = H(minimal(N) | PAD(g)), u = H(PAD(A) | PAD(B)), K = H(S),
/// M1 = H(H(N) xor H(g') | H(I) | s | A | B | K), M2 = H(A | M1 | K),
/// numbers hashed as minimal big-endian bytes unless padded
/// (PAD = group width in bytes). g' is PAD(g) for GrandSlam and
/// minimal(g) for pair-setup; B is hashed as the bytes received,
/// A as minimal bytes.

enum SRPHash {
    case sha256
    case sha512

    func digest(_ parts: [Data]) -> Data {
        switch self {
        case .sha256:
            var hasher: SHA256 = SHA256()
            for part in parts {
                hasher.update(data: part)
            }
            return Data(hasher.finalize())
        case .sha512:
            var hasher: SHA512 = SHA512()
            for part in parts {
                hasher.update(data: part)
            }
            return Data(hasher.finalize())
        }
    }
}

struct SRPError: Error, CustomStringConvertible {
    let message: String
    init(_ message: String) {
        self.message = message
    }
    var description: String { message }
}

struct SRPGroup {
    let n: BigUInt
    let g: BigUInt
    let hash: SRPHash
    let padGInM1: Bool
    /// Group width in bytes: PAD length.
    let length: Int
    /// k = H(minimal(N) | PAD(g)) as an integer.
    let k: BigUInt

    init(n: BigUInt, g: BigUInt, hash: SRPHash, padGInM1: Bool) {
        let width: Int = (n.bitLength + 7) / 8
        self.n = n
        self.g = g
        self.hash = hash
        self.padGInM1 = padGInM1
        self.length = width
        self.k = BigUInt(data: hash.digest([n.toData(),
                                            g.toData(paddedTo: width)]))
    }

    func pad(_ v: BigUInt) -> Data {
        v.toData(paddedTo: length)
    }

    func digest(_ parts: [Data]) -> Data {
        hash.digest(parts)
    }

    func hashInt(_ parts: [Data]) -> BigUInt {
        BigUInt(data: hash.digest(parts))
    }

    func u(a: BigUInt, b: BigUInt) -> BigUInt {
        hashInt([pad(a), pad(b)])
    }

    /// Client proof. `bBytes` is the server public value exactly as
    /// received (it is hashed as sent, not re-encoded).
    func m1(user: Data, salt: Data, a: BigUInt, bBytes: Data, key: Data) -> Data {
        let gBytes: Data = padGInM1 ? pad(g) : g.toData()
        let hashN: [UInt8] = [UInt8](digest([n.toData()]))
        let hashG: [UInt8] = [UInt8](digest([gBytes]))
        var xor: [UInt8] = [UInt8](repeating: 0, count: hashN.count)
        var i: Int = 0
        while i < hashN.count {
            xor[i] = hashN[i] ^ hashG[i]
            i += 1
        }
        return digest([Data(xor), digest([user]), salt, a.toData(), bBytes, key])
    }

    /// Server proof to expect.
    func m2(a: BigUInt, m1: Data, key: Data) -> Data {
        digest([a.toData(), m1, key])
    }

    // RFC 5054 2048-bit group, SHA-256 (GrandSlam sign-in).
    static let grandSlam: SRPGroup = SRPGroup(
        n: BigUInt(hex:
            "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050" +
            "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50" +
            "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8" +
            "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B" +
            "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748" +
            "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6" +
            "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6" +
            "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73"),
        g: BigUInt(2),
        hash: .sha256,
        padGInM1: true)

    // RFC 5054 3072-bit group, SHA-512 (pair-setup).
    static let pairSetup: SRPGroup = SRPGroup(
        n: BigUInt(hex:
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
            "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
            "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
            "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33" +
            "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
            "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864" +
            "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2" +
            "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"),
        g: BigUInt(5),
        hash: .sha512,
        padGInM1: false)
}

/// x = H(s | H(I ":" P)): the pair-setup convention.
func srpXWithUser(group: SRPGroup, salt: Data, user: Data, password: Data) -> BigUInt {
    group.hashInt([salt, group.digest([user, Data(":".utf8), password])])
}

/// x = H(s | H(":" P)): GrandSlam leaves the user out of x. `password`
/// here is the already-derived password bytes, not the typed password.
func srpXWithoutUser(group: SRPGroup, salt: Data, password: Data) -> BigUInt {
    group.hashInt([salt, group.digest([Data(":".utf8), password])])
}

struct SRPSession {
    let key: Data
    let clientProof: Data
    let serverProof: Data
    /// S as minimal bytes; GrandSlam derives session data from S itself.
    let premaster: Data
}

final class SRPClient {
    let group: SRPGroup
    private let a: BigUInt
    private let bigA: BigUInt

    init(group: SRPGroup) {
        self.group = group
        // Random 32-byte private value, regenerated until A fills the
        // whole group width, so padded and unpadded hashing of A agree.
        var candidateA: BigUInt = BigUInt()
        var candidateBigA: BigUInt = BigUInt()
        while true {
            candidateA = BigUInt(data: CryptoMore.randomData(count: 32))
            candidateBigA = group.g.modPow(exponent: candidateA, modulus: group.n)
            if candidateBigA.toData().count == group.length {
                break
            }
        }
        self.a = candidateA
        self.bigA = candidateBigA
    }

    /// A as minimal big-endian bytes (full group width by construction).
    func publicKey() -> Data {
        bigA.toData()
    }

    /// Runs the client exchange. `x` comes from `srpXWithUser` or
    /// `srpXWithoutUser`, matching the group's convention.
    func process(user: Data, salt: Data, serverPublic: Data, x: BigUInt) throws -> SRPSession {
        let bigB: BigUInt = BigUInt(data: serverPublic)
        if bigB % group.n == BigUInt() {
            throw SRPError("invalid SRP server public value")
        }
        let u: BigUInt = group.u(a: bigA, b: bigB)
        let kv: BigUInt = (group.k * group.g.modPow(exponent: x, modulus: group.n)) % group.n
        // (B - k*v) mod N, written so the subtraction never goes negative:
        // kv < N, so B + N - kv is always positive.
        let base: BigUInt = (bigB + group.n - kv) % group.n
        let s: BigUInt = base.modPow(exponent: a + u * x, modulus: group.n)
        let premaster: Data = s.toData()
        let key: Data = group.digest([premaster])
        let m1: Data = group.m1(user: user, salt: salt, a: bigA,
                                bBytes: serverPublic, key: key)
        return SRPSession(key: key,
                          clientProof: m1,
                          serverProof: group.m2(a: bigA, m1: m1, key: key),
                          premaster: premaster)
    }
}

/// Constant-time comparison (for equal-length inputs; a length mismatch
/// returns false immediately, as Python's compare_digest does).
func srpConstantTimeEqual(_ a: Data, _ b: Data) -> Bool {
    if a.count != b.count { return false }
    let aBytes: [UInt8] = [UInt8](a)
    let bBytes: [UInt8] = [UInt8](b)
    var diff: UInt8 = 0
    var i: Int = 0
    while i < aBytes.count {
        diff |= aBytes[i] ^ bBytes[i]
        i += 1
    }
    return diff == 0
}
