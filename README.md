# NovaForge (SwiftUI iOS app) — v0.5.0 (18), rebase

NovaForge signs and installs IPAs on your own iPhone with your own
Apple ID: Apple ID login, developer portal, device pairing, the
NovaForge tunnel, IPA codesigning/install, and profile refresh.

This version is a rebase: the app shell, pairing engine, Apple ID
login, and portal come from a build whose pairing + Picture in
Picture were proven on-device without crashing. The tunnel, device
session, signing, install, and refresh code was ported in from the
previous NovaForge line (v6.6). Nothing here fakes success; the one
stub is JIT, and the app says so.

## Build (GitHub Actions)

The repo workflow (`.github/workflows/build-ipa.yml`, already in the
repo) builds this source directly: XcodeGen → unsigned Release build
→ verify the packaged Info.plist contains `UIBackgroundModes: audio`
→ upload the `NovaForge-unsigned-ipa` artifact. Sign and install the
IPA with your signer. Version 0.5.0 (18) shows in Diagnostics.

Local build: `brew install xcodegen`, `xcodegen generate`, open
`NovaForge.xcodeproj`, pick your team, run on a real iPhone
(iOS 17+) in **Release** (SRP math is slow in Debug).

## What is real, what is stubbed

- **Pairing (real, proven base)** — RemotePairing announcer, mDNS,
  UDP ways, pair-setup M1–M6, Picture in Picture code window over
  Settings, silent-audio keep-alive (`UIBackgroundModes: audio`),
  code notification, `pairing.plist` record. Account tab →
  Start pairing → Settings › Privacy & Security › Developer Mode →
  "Pair with NovaForge" → type the code shown.
- **Apple ID login (real)** — GrandSlam SRP, anisette, two-factor
  (trusted devices / SMS / call), Xcode token. Account in Keychain;
  password never stored.
- **Developer portal (real)** — teams, devices, development
  certificate (RSA key in Keychain, CSR in Swift), App IDs, app
  groups, profiles, Increased Memory Limit.
- **NovaForge tunnel (ported, needs on-device proof)** — WireGuard
  loopback server in-app; import the config from Account tab into
  the WireGuard app once, turn the tunnel on, then Connect to Phone.
- **Device session / install / installed apps (ported)** — pair-verify,
  RSD services, AFC upload + installation_proxy install, misagent
  profiles.
- **IPA signing (ported)** — bundle layer, App ID assignment,
  profiles/entitlements, Mach-O codesigning, verify pass. Sign tab →
  choose IPA → Sign & Install.
- **Profile refresh (ported)** — Apps tab → refresh one app or
  Refresh all profiles; no re-signing, app data kept.
- **JIT (stub)** — not ported yet. The JIT tab says so and Enable
  changes nothing.
- **Logs (real)** — Diagnostics shows crash.log, pairing.log,
  apple.log, and device.log, written to disk as events happen, so a
  background kill still leaves the last stage readable next launch.

## If pairing fails or the app closes in the background

Account tab → **Diagnostics** → share the report. The Pair card also
warns in orange if the packaged build is missing Background Audio or
the Local Network usage description.

## Honest status

Written and merged without a Swift compiler on the authoring machine:
the rebase as a whole is uncompiled until the GitHub Actions build
runs, and pairing/tunnel/sign/install are only proven when tested on
the phone. Send build errors or the Diagnostics report back to be
fixed from evidence.
