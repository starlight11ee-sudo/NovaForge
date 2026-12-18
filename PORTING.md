# Porting status

NovaForge is a Swift port-in-progress of a Python original
(~11,129 lines). This file maps every original Python module to its
Swift status. Nothing marked "Not ported" is faked: the UI calls typed
interfaces in `NovaForge/Core/Unported.swift` whose default
implementations throw `NotPortedError`.

**Phase 2 (v5): device pairing, IPA codesigning and
install/refresh are ported**, on top of Phase 1 (Apple ID login +
developer portal, verified on a real iPhone: v4.3 compiled, installed
and signed in successfully). v5.3 compiled and installed, but pairing
failed on device: the announcement worked, yet the code never
arrived because iOS suspended NovaForge behind Settings before the
device's pair-setup connection was handled. **v5.4** adds the
original's answer — Picture in Picture (`Core/PairingPiP.swift`,
sample-buffer PiP + silent-audio keep-alive, `audio` background
mode) — plus a Pair & Tunnel status section with tunnel detection
(`Core/TunnelStatus.swift`). v5.4 is **not compiled yet** (written on
Linux, no Xcode); it will be compiled with a phone-based compile
tool that runs one `swiftc` command over every `.swift` file —
which is why this package contains no test files and no
dependencies beyond Apple system frameworks. JIT is the only module
still not ported.

> **v6.0 rollback note:** v5.7-v5.9 crashed/froze on the Pair tap, so v6.0 returns to the proven v5.6 tap path (pre-issued code, visible PiP host) with only minimal changes: the duplicate top code box removed (one code display in the Pairing section), a Copy Logs button, tap-path breadcrumb logs, and a BigUInt qhat clamp. The SRP precompute/spare, dropped-retry machinery, background-task renewal changes and hidden PiP host from v5.7-v5.9 are intentionally left out until the "connection was invalidated" failure can be diagnosed from Logs evidence on this known-good base.

## Status per original module

| Original Python module | Lines | Status | Swift location / notes |
|---|---:|---|---|
| main module (UI + CLI + orchestration) | 2675 | Partial | SwiftUI screens in `NovaForge/App/`; sign-in/App IDs in `Core/AppState.swift`; pair/sign/install/refresh orchestration in `Core/AppStatePhase2.swift` (App ID assignment, reuse, clash check, registry, renew logic). The web UI, CLI menus, icon saving and JIT orchestration are not ported. Masking helpers in `Core/Masking.swift`. |
| `wgloop.py` | 247 | **Ported** | `Core/WGLoop.swift` + `Core/Blake2s.swift`. Noise_IKpsk2 handshake, data loop with IP swap, UDP socket on 127.0.0.1:51820, exact client-config text. Untested against a real WireGuard client. |
| `pairing/tlv8.py` | 41 | **Ported** | `Core/TLV8.swift` (fragmentation + join). |
| `pairing/siphash.py` | 48 | **Ported** | `Core/SipHash.swift` (SipHash-2-4). |
| `pairing/opack.py` | 172 | **Ported** | `Core/OPACK.swift` (encode/decode, back-reference table). |
| `der.py` | 172 | **Ported** | `Core/DER.swift` (encoder, TLV reader, cert info, name values, UTCTime/GeneralizedTime). |
| `crypto.py` | 113 | **Ported** | `Core/CryptoHelpers.swift` (HKDF, ChaCha20-Poly1305, AES-GCM, X25519, Ed25519, SHA-256, PKCS#7) + `Core/CryptoMore.swift` (AES-CBC, PBKDF2, HMAC, RSA-2048 generate/load/sign, CSR). Note: the saved signing key is PKCS#1 DER (Security framework format), not the original's PKCS#8. |
| `state.py` | 113 | **Ported (adapted)** | `Core/AppState.swift`: same settings keys/defaults, JSON persistence with atomic write + file protection. Paths adapted to the iOS sandbox. |
| `log.py` | 75 | **Ported (adapted)** | `LogStore` in `Core/AppState.swift`: timestamped lines, last 400 kept in memory. |
| `srp.py` | 153 | **Ported (client)** | `Core/SRP.swift` + `Core/BigUInt.swift` (arbitrary-precision integers, word-at-a-time division, modpow). GrandSlam (2048-bit/SHA-256) and pair-setup (3072-bit/SHA-512) groups; client role; the pair-setup server role is in `Core/Pairing.swift`. |
| `apple/anisette.py` | 256 | **Ported** | `Core/Anisette.swift`: same server list, current-Mac/advertised claims, Android-ADI refusal, provisioning over WebSocket, get-headers with retries and -45061 recovery, per-(server, claim) identity files. |
| `apple/gsa.py` | 785 | **Ported** | `Core/GrandSlam.swift`: URL bag, SRP sign-in (s2k/s2k_fo), hsc-434 resync, session-data decrypt, two-factor (trusted devices / text / call, incl. 412 and recently-sent-code handling), Xcode app token, server/claim rotation, saved route, session save/resume. The diagnostic probe helper was not ported. |
| `apple/portal.py` | 359 | **Ported** | `Core/Portal.swift`: teams, devices, development certificates (list/revoke/get-or-create via CSR), App IDs (list/create/update/delete), app groups, provisioning profiles, Increased Memory Limit. Certificate import/adopt was not ported. Machine name and CSR subject now say NovaForge. |
| `http.py` | 436 | **Replaced** | `Core/HTTPClient.swift` on URLSession (+ WebSocket task for anisette provisioning) and plist helpers. Header casing/order and TLS fingerprint differ from the original's hand-written HTTP/1.1 client — a known risk if Apple starts refusing URLSession-shaped requests. |
| `sign/bundle.py` | 763 | **Ported** | `Core/BundleSign.swift`: bundles, identifier rewriting, profile embedding, entitlements, extension removal, 32-bit dropping, LiveContainer copy transform, verify. Whole IPA held in memory; bzip2/lzma entries refused. `Core/ZipReader.swift` + `Core/IPAInspector.swift` remain the inspector. |
| `pairing/flow.py` | 111 | **Ported** | `Core/Pairing.swift` (`PairingRunner`): 3 tries, 10-minute wait, local-network refusal detection, cancel. The flow's Picture in Picture keep-alive/code display is `Core/PairingPiP.swift` (v5.4; v5.3 omitted it and pairing failed on device for exactly that reason). Legacy-record adoption not ported (no legacy location). |
| `pairing/host.py` | 193 | **Ported** | `Core/Pairing.swift`: pair-setup M1–M6 server role incl. SRP server (on `SRPGroup.pairSetup` + `BigUInt`). |
| `pairing/announcer.py` | 279 | **Ported** | `Core/Pairing.swift`: hand-rolled mDNS announcements through the original's ways (no Bonjour/multicast entitlement), goodbyes, live.json sweep, background-task assertion. |
| `pairing/identity.py` | 112 | **Ported** | `Core/PairingIdentity.swift`: host identity, peer, `pairing.plist` with the original keys. |
| `pairing/mdns.py` | 103 | **Ported (builder)** | `Core/Pairing.swift` builds the PTR/SRV/TXT/A response packet; the parser had no caller and was not ported. |
| `pairing/netinfo.py` | 175 | **Ported (adapted)** | `getifaddrs` instead of parsing `ifconfig` output (en0 preferred, VPN/cellular interfaces excluded). |
| `pairing/ways.py` | 155 | **Ported** | All 11 announcement ways, spec-driven; the default three are used, the rest for the sweep. |
| `device/rppairing.py` | 181 | **Ported** | Pair-verify + encrypted control channel + TCP listener creation: `RPPairingControl` in `Core/Pairing.swift`, and the session's own control channel in `Core/DeviceSession.swift`. |
| `device/session.py` | 355 | **Ported** | `Core/DeviceSession.swift`: control channel, TLS-PSK CDTunnel, RSD service map, Wi-Fi/mobile-data check. |
| `device/xpc.py` | 358 | **Ported** | `Core/RemoteXPC.swift`: XPC objects in a minimal HTTP/2 client (not OPACK — XPC's own binary format), file transfers with flow control. |
| `device/services.py` | 309 | **Ported** | `Core/DeviceSession.swift`: AFC upload, installation_proxy install/list/uninstall, misagent profile install/list, lockdown values, Developer Mode check. house_arrest/AFC reading (JIT only) not ported; profile removal was not in the original. |
| `device/tcp.py` | 400 | **Ported** | `Core/DeviceTCP.swift`: POSIX socket client + userspace TCP-over-IPv6 stack for tunnel service ports. |
| `device/tls_psk.py` | 221 | **Ported** | `Core/DeviceTLS.swift`: hand-rolled TLS 1.2 PSK client (AES-256-CBC-SHA384 / AES-128-CBC-SHA), as the original; Network-framework PSK does not negotiate these CBC suites reliably. |
| `device/jit.py` | 563 | Not ported | Interface: `JITEnabling` in `Core/Unported.swift`. TODO(jit). |
| `sign/codesign.py` | 463 | **Ported** | `Core/CodeSign.swift`: Mach-O thin/fat, CodeDirectory v0x20400, superblob, requirements, XML+DER entitlements, CMS with Apple cdhash attributes, embedded WWDR/root chain. Thin binaries signed in memory. |
| `sign/p12.py` | 214 | **Ported** | `Core/P12.swift`: PKCS#12 make (PBES2) + open. Export wired in Settings (password = certificate machine id). |
| `sign/zipwriter.py` | 166 | **Ported** | `Core/ZipWriter.swift`: raw copy of unchanged entries, deflate for new ones, modes/symlinks, ZIP64. |
| `png.py` | 165 | Not ported | CgBI PNG uncrush for icons. |
| `icons.py` | 19 | Not ported | Icon helper; IPA inspector already reports icon file names. |
| `ashell.py` | 95 | Not applicable | Terminal-app integration; a native app does not need it. |
| artwork module | 76 (2.3 MB blob) | Not copied | Embedded artwork blob intentionally left out; add a real app icon in `Assets.xcassets`. |
| `certs/*.cer` | — | **Embedded** | Apple root/WWDR chain certificates embedded as data constants in `Core/CodeSign.swift` for the CMS chain. |

## Suggested next steps

1. **Verify v5.4 pairing on a device**: compile v5.4, allow Local
   Network + Notifications, tap Pair this iPhone (the PiP code
   window should float), then Settings → Developer Mode → Pair
   with NovaForge, passcode, type the code from the floating
   window. Then switch the tunnel on (NovaForge tunnel row →
   Connected, green check), connect, sign & install a small test
   IPA, then refresh.
2. Fix whatever the compiler or the device objects to; error logs +
   the Logs screen pinpoint it.
3. **JIT** (`device/jit.py`) last, if wanted.

## Known risks / things to verify when compiling

- Phase 2 code is uncompiled. Likely friction points are Darwin
  socket/`getifaddrs`/`getaddrinfo` C-API signatures in
  `Pairing.swift` / `DeviceTCP.swift`, nested `[String: Any]`
  literals, and SwiftUI bindings in the new screens.
- Pairing backgrounding was the v5.3 failure; v5.4 adds sample-
  buffer Picture in Picture + silent audio (`PairingPiP.swift`).
  Remaining risks: PiP needs the `audio` background mode to survive
  packaging (declared in Info.plist/project.yml; failure is logged
  and shown, notification is the fallback), and the PiP delegate/
  frame code is uncompiled — `PairingPiP.swift` delegate signatures
  and CMSampleBuffer creation are the spots to check first if the
  compiler objects.
- URLSession sends its own header order/casing and TLS fingerprint,
  unlike the original's hand-written HTTP client (Phase 1 login
  worked on-device despite this).
- `WGLoop` uses POSIX UDP sockets (`Darwin`) bound to 127.0.0.1:51820;
  `Info.plist` carries `NSLocalNetworkUsageDescription`.
- Signing holds the whole IPA plus its largest binary a few times
  over in memory; very large IPAs may pressure memory. ZIP64 reading
  in the inspector still throws a clear error (the writer emits
  ZIP64 when needed).
- The app icon set is empty placeholders; Xcode will warn until real
  icon images are added.

## v5.5

Pairing: code pre-issued and shown in-app before Settings (deviation from the original, which made the code at M1 and showed it via PiP; pre-issuing removes the background-delivery dependency), drop-retry with fresh code, background-task renewal, PiP hardening (DisplayImmediately frames, possible-KVO start, fresh controller per run, packaged background-mode self-check in Logs), clean Pair & Tunnel UI.


## v6.1 note

Logs are now persistent: every line is appended and flushed to
`Application Support/NovaForge/novaforge.log`, previous-session lines
load on launch, and Copy Logs copies the full file. Pair-setup stage
logging (handshake, M1-M6, SRP timing, proof result) pinpoints where a
crash or connection drop happens. Trap guards added in OPACK decoding,
BigUInt division correction, and SRP client-public validation.

## v6.2 note

Crash after "M5 decrypted" / before "M6 sent" (v6.1 persistent-log
evidence): granular M6 stage logging, SIGPIPE ignored during pairing,
M6 key/signature length guards, async background-task begin/end.

## v6.3 (0.4.0 build 13)
- PiP black window: pixel buffers are now IOSurface-backed (the PiP
  window is another process and cannot see non-IOSurface buffers),
  frames are rendered once in the foreground and the cached BGRA
  bytes are re-enqueued in the background (no graphics drawing while
  backgrounded), timebase re-anchored at start, monotonic PTS,
  enqueue readiness/status logging.
- M6 send crash hardening: granular logs inside sendTLV/sendFrame/
  write loop, session socket protected from shutdown after proof OK,
  background-task expiry ends synchronously, log/record files use
  completeUntilFirstUserAuthentication protection.

## v6.4 (0.4.2 build 15)

Process died ~17-22 s after Pair tap regardless of stage (M6 send
in attempt 2, announcing in attempt 1): keep-alive failure, not
protocol. The original kept a-shell alive with a canvas
captureStream(8 fps) redrawn at 4 fps with a toggling 1x1 pixel,
muted video, replay on pause/visibilitychange — no silent audio.
Ours enqueued byte-identical static frames with 1 s duration at
2 fps. Fixes: toggling corner pixel every frame, frame duration
matched to the 0.5 s interval, 44.1 kHz stereo 1-LSB near-silence
(was 8 kHz mono digital zero) with play()/isPlaying logging and
interruption restart, 5 s keep-alive heartbeat log (audio state,
backgroundTimeRemaining, available memory), background-task
expiry ends before logging, tunnel addresses (10.7/10.8) never
announced via the route fallback, sendTLV entry log.

## v6.5 (0.4.3 build 16) — keep-alive merge
Merged the pairing keep-alive approach from the user's other Swift
app (where pairing succeeded once, with no Picture in Picture):
silent audio starts FIRST at the Pair tap, .playback/.default,
full volume 1 s 8 kHz mono silence, interruption +
media-services-reset observers, time-sensitive code notification.
PiP is now opt-in via the Pair screen toggle, off by default,
because with PiP live the process died ~17-22 s after the tap.
Heartbeat logs every ~5 s (audioPlaying, bgRemaining, availMem).
Removed the INFOPLIST_KEY_UIBackgroundModes duplicate; the manual
Info.plist carries UIBackgroundModes: audio.

## v6.6 (0.4.4 build 17) — proven PiPController design
Replaced PairingPiP internals with the design from the user's
newer other Swift app, where pairing + PiP work with no crash:
one layer/controller created once and reused, control timebase
set once at init (host clock, rate 1, never re-anchored/flushed
on start), DispatchSourceTimer 500 ms on main queue, fresh
640x360 BGRA IOSurface frame drawn every render (including
backgrounded), duration invalid + PTS host-now +
DisplayImmediately attachment, flush-if-failed then unconditional
enqueue, setPlaying no-op, live time range. Removed cached
frames, corner-pixel toggle, isReadyForMoreMediaData guard,
fresh-controller-per-run, and PiP's own silent audio (KeepAlive
runs together with PiP, started first). PiP default ON again via
new defaults key novaforge.pipEnabled.v2; content updates mirror
the proven app (Pairing/Connected/spaced code/Paired/Failed,
stop after 5 s).
