import AVFoundation
import UIKit
import UserNotifications

/// The pairing must keep announcing while Settings is in front. The Python tool used Picture in Picture;
/// a native app can hold a silent audio session (UIBackgroundModes: audio) and show the code as a notification.
final class KeepAlive {
    static let shared = KeepAlive()
    private var player: AVAudioPlayer?
    private var task: UIBackgroundTaskIdentifier = .invalid

    private var observing = false

    func start() {
        let session = AVAudioSession.sharedInstance()
        try? session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
        try? session.setActive(true)
        if player == nil, let p = try? AVAudioPlayer(data: KeepAlive.silence()) {
            p.numberOfLoops = -1; p.prepareToPlay(); player = p
        }
        player?.play()
        observe()
        if task == .invalid { task = UIApplication.shared.beginBackgroundTask(withName: "novaforge.pairing") { [weak self] in self?.endTask() } }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    private func observe() {
        guard !observing else { return }
        observing = true
        let nc = NotificationCenter.default
        for name in [AVAudioSession.interruptionNotification, AVAudioSession.mediaServicesWereResetNotification] {
            nc.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                guard let self, self.player != nil else { return }
                try? AVAudioSession.sharedInstance().setActive(true)
                self.player?.play()
            }
        }
    }

    func stop() {
        player?.stop(); player = nil
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        endTask()
    }

    private func endTask() {
        if task != .invalid { UIApplication.shared.endBackgroundTask(task); task = .invalid }
    }

    func notify(code: String) {
        let c = UNMutableNotificationContent()
        c.title = "NovaForge pairing code"; c.body = code
        c.interruptionLevel = .timeSensitive
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "novaforge.code", content: c, trigger: nil))
    }

    /// One second of 16-bit mono 8 kHz silence as a WAV.
    private static func silence() -> Data {
        let rate: UInt32 = 8000, samples = Int(rate), dataLen = UInt32(samples * 2)
        func le32(_ v: UInt32) -> Data { withUnsafeBytes(of: v.littleEndian) { Data($0) } }
        func le16(_ v: UInt16) -> Data { withUnsafeBytes(of: v.littleEndian) { Data($0) } }
        var d = Data("RIFF".utf8) + le32(36 + dataLen) + Data("WAVEfmt ".utf8) + le32(16) + le16(1) + le16(1)
        d += le32(rate) + le32(rate * 2) + le16(2) + le16(16) + Data("data".utf8) + le32(dataLen)
        d += Data(count: samples * 2)
        return d
    }
}
