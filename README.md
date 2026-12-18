# NovaForge

NovaForge is a native SwiftUI iOS app (iOS 16+) — a work-in-progress Swift
port of an open-source Python tool that signs and installs iPhone apps
on-device using your own Apple ID.

> **Honest status:** the original Python project is about 11,000 lines
> implementing Apple ID GSA/SRP login, anisette, the developer portal,
> device pairing, a WireGuard loopback, device XPC services, and IPA
> codesigning/install. Phase 1 (v4.3) made **Apple ID login and the
> developer portal functional** and was verified on a real iPhone.
> Phase 2 (v5.3) compiled and installed; pairing then failed on
> device: NovaForge showed in Settings > Developer Mode but the
> 6-digit code never arrived, because iOS suspended the app while
> Settings was in front. **v5.4 fixes that** with a Picture in
> Picture code window + silent-audio keep-alive (the original's
> approach), and adds a **Pair & Tunnel** status section (pairing
> state, tunnel Connected/Not connected for either tunnel app,
> Pair this iPhone button). v5.4 itself is **not compiled yet**
> (written on Linux, no Xcode) — compile + pairing retest is the
> verification loop. JIT is still not ported. See
> [PORTING.md](PORTING.md) for the exact per-file status.

> **v6.0 rollback note:** v5.7-v5.9 crashed/froze on the Pair tap, so v6.0 returns to the proven v5.6 tap path (pre-issued code, visible PiP host) with only minimal changes: the duplicate top code box removed (one code display in the Pairing section), a Copy Logs button, tap-path breadcrumb logs, and a BigUInt qhat clamp. The SRP precompute/spare, dropped-retry machinery, background-task renewal changes and hidden PiP host from v5.7-v5.9 are intentionally left out until the "connection was invalidated" failure can be diagnosed from Logs evidence on this known-good base.

## What works now (ported code)

- **Apple ID sign-in** (`NovaForge/Core/GrandSlam.swift`,
  `Anisette.swift`, `SRP.swift`, `BigUInt.swift`) — GrandSlam SRP-6a
  login (s2k / s2k_fo, PBKDF2), anisette provisioning through the same
  public servers the original uses, two-factor codes (trusted devices,
  or a trusted number by text/call), the Xcode app token, session
  save/resume without storing the password, and the original's
  server/claim rotation when Apple refuses an identity. The password
  never leaves the device except as the SRP proof; session tokens are
  kept in the app sandbox with file protection.
- **Developer portal** (`NovaForge/Core/Portal.swift`) — teams
  (free/paid), App IDs (list with days left, create, delete), devices,
  development certificates (get-or-create with a real RSA key + CSR),
  app groups, provisioning-profile download, and the Increased Memory
  Limit capability call. The App IDs screen shows real data once you
  are signed in.
- **WireGuard loopback server** (`NovaForge/Core/WGLoop.swift`) — full
  Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s handshake + data loop on
  `127.0.0.1:51820`, including a from-scratch BLAKE2s implementation and
  the exact client config text to import into the WireGuard app.
- **IPA inspector** — pick any `.ipa` in the Sign tab and see its bundle
  ID, name, version/build, minimum iOS, extensions, icon names and
  whether a provisioning profile is embedded. Uses a hand-written ZIP
  central-directory reader (stored + deflate entries).
- **Device pairing** (`NovaForge/Core/Pairing.swift`,
  `PairingIdentity.swift`, `PairingPiP.swift`) — announces NovaForge
  as a pairable host (hand-rolled mDNS, as the original), pair-setup
  SRP server role, 6-digit code shown in a Picture in Picture
  window that floats over Settings (which also keeps NovaForge
  running behind Settings, plus a silent-audio keep-alive and a
  backup notification), pairing record saved as `pairing.plist`
  and shareable. PiP needs the `audio` background mode, declared
  in `Info.plist`/`project.yml`; if a packaging step drops it, PiP
  fails visibly in the Pair screen and Logs.
- **Pair & Tunnel status** (`NovaForge/Core/TunnelStatus.swift`) —
  Home/Pair/WireGuard show Pairing (Not paired/Paired) and
  NovaForge tunnel (Connected with a green check when the
  10.7.0.x loopback tunnel is up through either tunnel app,
  detected via interface addresses + a route probe; heuristic —
  it proves addressing/route, not a packet round-trip).
- **IPA codesigning** (`BundleSign.swift`, `CodeSign.swift`,
  `ZipWriter.swift`, `P12.swift`) — bundle-ID rewriting incl.
  extensions, App ID assignment/reuse, provisioning profiles,
  entitlements, Mach-O signing with CMS, extension removal,
  increased-memory, signed-IPA share/export, certificate .p12 export
  (Settings; password = certificate machine id).
- **Install + refresh** (`DeviceSession.swift`, `DeviceTCP.swift`,
  `DeviceTLS.swift`, `RemoteXPC.swift`) — pair-verify, TLS-PSK
  tunnel, RSD services, AFC upload + installation_proxy install,
  installed-apps list, misagent profile install for the weekly
  7-day refresh.
- **Protocol building blocks** — arbitrary-precision integers, SRP,
  TLV8, SipHash-2-4, OPACK encode/decode (with back-references), a DER
  encoder/reader subset (including X.509 certificate info), and crypto
  helpers (HKDF, ChaCha20-Poly1305, AES-GCM, AES-CBC, PBKDF2, HMAC,
  X25519, Ed25519, RSA-2048 generate/sign, CSR building, SHA-256,
  PKCS#7).
- **Settings + logs** — same settings keys/defaults as the original,
  persisted as JSON with file protection; in-memory log (400 lines).
- **Full UI flow** — Home/status, Pair Device, Apple ID account,
  Sign & Install, App IDs, Refresh, WireGuard, Logs, Settings.

## Test it: pair, sign & install, refresh

Prerequisites: Developer Mode ON (Settings → Privacy & Security →
Developer Mode; restart + passcode), Wi-Fi joined, the free
WireGuard app installed with NovaForge's tunnel config added
(WireGuard tab → copy/share → import), and NovaForge signed in with
your Apple ID (Home → Apple ID Account).

1. **Pair** — Home → Pair this iPhone (or Pair Device). Allow Local
   Network + Notifications. Tap **Pair this iPhone**: the code
   window starts floating (Picture in Picture). Open Settings →
   Privacy & Security → Developer Mode → **Pair with NovaForge**,
   enter your passcode, and type the 6-digit code shown in the
   floating window (also sent as a notification). Do not close
   the floating window until it says Paired. If an old "NovaForge"
   entry sits under Paired Devices, remove it first.
2. **Tunnel on** — WireGuard tab → Start Server, then switch the
   tunnel ON in the WireGuard app (or the other tunnel app) and
   come back. The **NovaForge tunnel** row should turn Connected
   with a green check. Keep NovaForge open.
3. **Connect** — Pair Device → Connect to Phone. If it fails while
   Mobile Data is on: turn Mobile Data OFF from Control Center,
   connect, then turn it back ON.
4. **Sign & install** — Sign tab → Choose IPA File (start with a
   small app) → Sign & Install. Watch the progress line and Logs.
   Free-team limits: 10 App IDs, 3 installed apps, 7-day expiry.
   If App IDs are full, reuse an existing one or delete old ones
   (Home → App IDs); if certificates are full, revoke one from the
   list the Sign tab shows.
5. **Refresh** — within 6 days, Home → Refresh Profiles → Refresh
   All Profiles (tunnel ON). App data is kept.
6. Any failure: screenshot of the error plus the Logs screen is the
   most useful bug report.

## What does not work yet

JIT only. Its interface throws "not ported yet" instead of faking
success. Details in [PORTING.md](PORTING.md).

---

## How to compile it yourself (Mac)

You need a Mac with **Xcode 15 or newer** and **XcodeGen**.

### 1. Install XcodeGen (once)

```sh
brew install xcodegen
```

(No Homebrew? Get it from <https://brew.sh>, or download XcodeGen from
<https://github.com/yonaskolb/XcodeGen/releases>.)

### 2. Generate the Xcode project

Unzip this project, then in Terminal:

```sh
cd NovaForge-Swift
xcodegen generate
open NovaForge.xcodeproj
```

### 3. Set your signing team

In Xcode:

1. Select the **NovaForge** project in the left sidebar.
2. Select the **NovaForge** target → **Signing & Capabilities** tab.
3. Tick **Automatically manage signing**.
4. Under **Team**, pick your Apple ID (add it first via
   Xcode → Settings → Accounts if it is not listed).
5. If Xcode complains the bundle ID is taken, change
   **Bundle Identifier** from `com.novaforge.app` to something unique,
   e.g. `com.yourname.novaforge`.

A free Apple ID works; apps signed with it expire after 7 days and can
be re-installed from Xcode.

### 4. Run it

- Pick your iPhone (connected by cable, or paired over Wi-Fi) in the
  device menu at the top of Xcode, then press **▶ Run** (Cmd+R).
- First launch on the phone: go to **Settings → General → VPN & Device
  Management** and trust your developer certificate.
- The simulator also works for looking around the UI, but the WireGuard
  loopback is meant for a real device.

### Making an IPA from Xcode

1. Device menu → **Any iOS Device (arm64)**.
2. **Product → Archive**.
3. In the Organizer, **Distribute App → Custom → Development** (or
   Ad Hoc with a paid account) and export. You get a signed `.ipa`.

---

## Alternative: build an unsigned IPA with GitHub Actions (no Mac needed)

> Note: this package intentionally contains no unit-test target and no
> `XCTest` import. Some phone-based compile tools compile every `.swift`
> file they find with a single `swiftc` command, and test files break
> that build with "no such module 'XCTest'".

This project includes `.github/workflows/build-ipa.yml`.

1. Create a GitHub repository and push this folder to it
   (the `.github` folder must be at the repository root — if you push
   the contents of `NovaForge-Swift/` as the repo root, you are set).
2. On GitHub, open the **Actions** tab → **Build unsigned IPA** →
   **Run workflow**.
3. When it finishes, download the **NovaForge-unsigned-ipa** artifact.
   Inside is `NovaForge-unsigned.ipa`.

**An unsigned IPA cannot be installed directly.** Sign it first with
your own Apple ID using e.g. AltStore, SideStore, or Xcode
(Devices and Simulators → install app), then install it. Free-account
signatures expire after 7 days.

---

## Using the WireGuard loopback

1. Install the free **WireGuard** app from the App Store.
2. In NovaForge, open the **WireGuard** tab, copy/share the tunnel
   config, and import it into WireGuard as a new tunnel.
3. In NovaForge, tap **Start Server** (listens on `127.0.0.1:51820`).
4. Switch the tunnel on in WireGuard and keep NovaForge open.

This is the same loopback setup SideStore-style tools use; the keys in
the config are shipped constants, not personal keys.

## Project layout

```
project.yml                     XcodeGen spec (bundle id, targets, iOS 16+)
.github/workflows/build-ipa.yml GitHub Actions unsigned-IPA build
NovaForge/
  App/                          SwiftUI app + screens
  Core/                         Ported login/portal/pairing/signing/device code
  Resources/Assets.xcassets     App icon placeholder (add your own art)
  Info.plist
PORTING.md                      Per-file port status vs the Python original
LICENSE                         MIT (original project)
```

## Credits

NovaForge is a Swift port-in-progress of an open-source Python tool;
the hard protocol work behind the original belongs to its authors.
The original code is MIT-licensed; see [LICENSE](LICENSE), whose
copyright notice is retained as the MIT license requires.

## v5.5 pairing fixes

The pairing code is now shown in NovaForge as soon as pairing starts — note it before opening Settings, so pairing no longer depends on the floating Picture in Picture window or a notification arriving while backgrounded. If a connection drops mid-pairing, NovaForge keeps announcing and tapping Pair again in Settings issues a fresh code. The Pair & Tunnel section is cleaned up (green check only when paired/connected, standard Pair button). An `Info.plist` copy also sits at the project root for packagers that look there; it declares the `audio` background mode PiP needs. At pairing start the app logs the background modes actually present in the packaged app (`pip: background modes in packaged Info.plist: ...` in Logs).


## v6.1 note

Logs are now persistent: every line is appended and flushed to
`Application Support/NovaForge/novaforge.log`, previous-session lines
load on launch, and Copy Logs copies the full file. Pair-setup stage
logging (handshake, M1-M6, SRP timing, proof result) pinpoints where a
crash or connection drop happens. Trap guards added in OPACK decoding,
BigUInt division correction, and SRP client-public validation.

## v6.2 note

Persistent logs from v6.1 pinpointed a crash after pair-setup M5 was
decrypted, before "M6 sent" was logged (PiP background mode confirmed
absent from the packaged Info.plist, so PiP cannot start). v6.2 adds
granular persistent logging between every M6 step (accessoryX, identity
signature, OPACK, TLV8, seal, frame send, paired/record-save/UI), ignores
SIGPIPE for the pairing run (accepted sockets already had SO_NOSIGPIPE),
guards key/signature lengths in the M6 path, and makes background-task
begin/end asynchronous to avoid any main-queue deadlock on foreground
return. If pairing still crashes, the last log line names the exact step.
