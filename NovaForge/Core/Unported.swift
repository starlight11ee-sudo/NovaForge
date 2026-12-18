import Foundation

/// The one module that is NOT ported yet: JIT. Apple ID login, the
/// developer portal, device pairing, the device session/install path
/// and IPA codesigning are ported — see GrandSlam.swift, Portal.swift,
/// Pairing.swift, DeviceSession.swift and BundleSign.swift. The JIT
/// default implementation throws `NotPortedError` — nothing here
/// pretends to enable JIT. See PORTING.md for the full per-file
/// mapping to the original Python modules.
public struct NotPortedError: Error, CustomStringConvertible {
    public let module: String
    public let pythonFile: String
    public init(module: String, pythonFile: String) {
        self.module = module
        self.pythonFile = pythonFile
    }
    public var description: String {
        "\(module) is not ported to Swift yet (original: \(pythonFile)). "
            + "See PORTING.md."
    }
}

// MARK: - JIT

public protocol JITEnabling {
    /// TODO(jit): port device/jit.py (developer disk image / cryptex
    /// install, debugserver launch with get-task-allow).
    func enableJIT(bundleID: String) async throws
}

public struct UnportedJIT: JITEnabling {
    public init() {}
    public func enableJIT(bundleID: String) async throws {
        throw NotPortedError(module: "JIT",
                             pythonFile: "device/jit.py")
    }
}
