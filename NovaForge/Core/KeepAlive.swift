import AVFoundation
import Darwin
import UIKit
import UserNotifications

/// Background keep-alive for pairing, merged from the user's other
/// Swift app where pairing succeeded without Picture in Picture:
/// a silent looping audio track under a .playback session
/// (UIBackgroundModes: audio), started FIRST at the Pair tap,
/// before announcing. Full player volume (the track itself is
/// silence), .default mode, interruption + media-services-reset
/// observers that restart playback, a background task, and a
/// time-sensitive notification carrying the code.
///
/// PiP is now opt-in (off by default): in this app the process
/// died ~17-22 s after the Pair tap with PiP live, while the
/// no-PiP app paired. KeepAlive is the primary mechanism.
public final class KeepAlive {
    public static let shared = KeepAlive()

    private var player: AVAudioPlayer?
    private var task: UIBackgroundTaskIdentifier = .invalid
    private var observing = false
    private var heartbeatTimer: Timer?
    private var heartbeatCount = 0
    private(set) var isRunning = false

    private init() {}

    /// Start audio first, then background task + observers.
    /// Call on the main thread from the Pair tap, before the
    /// announcer starts.
    public func start() {
        let apply: () -> Void = { [weak self] in
            guard let self = self else { return }
            self.isRunning = true
            let session = AVAudioSession.sharedInstance()
            do {
                try session.setCategory(
                    .playback, mode: .default,
                    options: [.mixWithOthers])
                try session.setActive(true)
            } catch {
                NovaLog.log("keepalive: audio session failed: "
                    + "\(error)")
            }
            if self.player == nil {
                do {
                    let p = try AVAudioPlayer(
                        data: KeepAlive.silenceWAV())
                    p.numberOfLoops = -1
                    // Full volume: the track is silence. A near-zero
                    // volume can be treated as not really playing.
                    p.volume = 1.0
                    p.prepareToPlay()
                    self.player = p
                } catch {
                    NovaLog.log("keepalive: player failed: \(error)")
                }
            }
            let started: Bool = self.player?.play() ?? false
            NovaLog.log("keepalive: silent audio play() \(started), "
                + "isPlaying \(self.player?.isPlaying ?? false), "
                + "category \(session.category.rawValue), "
                + "mode \(session.mode.rawValue), "
                + "otherAudio \(session.isOtherAudioPlaying)")
            self.observe()
            if self.task == .invalid {
                self.task = UIApplication.shared
                    .beginBackgroundTask(
                        withName: "NovaForge pairing") { [weak self] in
                        // End synchronously; logging first can miss
                        // the expiry deadline and get the process
                        // killed.
                        self?.endTask()
                        NovaLog.log("keepalive: background task "
                            + "expired and ended")
                    }
            }
            UNUserNotificationCenter.current()
                .requestAuthorization(
                    options: [.alert, .sound]) { _, _ in }
            self.startHeartbeat()
            // Recheck shortly after start; restart if not playing.
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
                [weak self] in
                guard let self = self, self.isRunning else { return }
                NovaLog.log("keepalive: after 1s isPlaying "
                    + "\(self.player?.isPlaying ?? false), time "
                    + String(format: "%.2f",
                             self.player?.currentTime ?? -1))
                if self.player?.isPlaying != true {
                    try? AVAudioSession.sharedInstance()
                        .setActive(true)
                    self.player?.play()
                }
            }
        }
        if Thread.isMainThread { apply() }
        else { DispatchQueue.main.async(execute: apply) }
    }

    public func stop() {
        let apply: () -> Void = { [weak self] in
            guard let self = self else { return }
            self.isRunning = false
            self.heartbeatTimer?.invalidate()
            self.heartbeatTimer = nil
            self.player?.stop()
            self.player = nil
            try? AVAudioSession.sharedInstance().setActive(
                false, options: [.notifyOthersOnDeactivation])
            self.endTask()
            NovaLog.log("keepalive: stopped")
        }
        if Thread.isMainThread { apply() }
        else { DispatchQueue.main.async(execute: apply) }
    }

    /// The code as a time-sensitive notification, visible over
    /// Settings while entering it.
    public func notify(code: String) {
        let content = UNMutableNotificationContent()
        content.title = "NovaForge pairing code"
        content.body = code
        content.interruptionLevel = .timeSensitive
        content.sound = .default
        UNUserNotificationCenter.current().add(
            UNNotificationRequest(
                identifier: "novaforge-pairing-code",
                content: content, trigger: nil))
    }

    private func observe() {
        guard !observing else { return }
        observing = true
        let center = NotificationCenter.default
        for name in [AVAudioSession.interruptionNotification,
                     AVAudioSession
                        .mediaServicesWereResetNotification] {
            center.addObserver(
                forName: name, object: nil, queue: .main) {
                [weak self] _ in
                guard let self = self, self.isRunning,
                      self.player != nil else { return }
                NovaLog.log("keepalive: audio interruption/reset; "
                    + "restarting")
                try? AVAudioSession.sharedInstance()
                    .setActive(true)
                self.player?.play()
            }
        }
    }

    private func endTask() {
        if task != .invalid {
            UIApplication.shared.endBackgroundTask(task)
            task = .invalid
        }
    }

    /// Heartbeat every ~5 s during pairing: if the process dies
    /// in the background, the last line shows whether audio was
    /// playing, background time remaining, and memory headroom
    /// (suspension vs jetsam).
    private func startHeartbeat() {
        heartbeatTimer?.invalidate()
        heartbeatCount = 0
        let timer = Timer(timeInterval: 5.0, repeats: true) {
            [weak self] _ in
            guard let self = self, self.isRunning else { return }
            self.heartbeatCount += 1
            let app = UIApplication.shared
            let remaining = app.backgroundTimeRemaining
            let remainingText = remaining > 1_000_000
                ? "unlimited"
                : String(format: "%.0fs", remaining)
            let availMB = Int(os_proc_available_memory())
                / (1024 * 1024)
            NovaLog.log("keepalive: heartbeat "
                + "#\(self.heartbeatCount) "
                + "appState \(app.applicationState.rawValue) "
                + "audioPlaying \(self.player?.isPlaying ?? false) "
                + "audioTime "
                + String(format: "%.1f",
                         self.player?.currentTime ?? -1)
                + " bgRemaining \(remainingText) "
                + "availMem \(availMB)MB")
            if self.player?.isPlaying != true {
                try? AVAudioSession.sharedInstance()
                    .setActive(true)
                self.player?.play()
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        heartbeatTimer = timer
    }

    /// One second of 16-bit mono 8 kHz silence as a WAV, exactly
    /// as in the app where pairing succeeded.
    private static func silenceWAV() -> Data {
        let rate: UInt32 = 8000
        let samples = Int(rate)
        let dataLen = UInt32(samples * 2)
        func le32(_ v: UInt32) -> Data {
            withUnsafeBytes(of: v.littleEndian) { Data($0) }
        }
        func le16(_ v: UInt16) -> Data {
            withUnsafeBytes(of: v.littleEndian) { Data($0) }
        }
        var d = Data("RIFF".utf8) + le32(36 + dataLen)
            + Data("WAVEfmt ".utf8) + le32(16) + le16(1) + le16(1)
        d += le32(rate) + le32(rate * 2) + le16(2) + le16(16)
            + Data("data".utf8) + le32(dataLen)
        d += Data(count: samples * 2)
        return d
    }
}
