import AVFoundation
import AVKit
import CoreMedia
import CoreVideo
import Darwin
import Foundation
import UIKit

/// Picture in Picture keep-alive + pairing-code display.
///
/// Why this exists (the v5.3 pairing failure): NovaForge announced
/// itself fine and showed up in Settings > Developer Mode, but the
/// 6-digit code never arrived. The code is only created when the
/// device connects and sends pair-setup M1 — which happens while the
/// user is in Settings, with NovaForge in the background. iOS
/// suspends a backgrounded app within seconds; the ~30 s
/// background-task assertion was not enough for the tap + passcode +
/// code-entry dance, so the announcer sockets froze before M1 was
/// handled and no code event ever fired (and a notification cannot
/// be posted by a suspended process).
///
/// The original implementation solved exactly this with Picture in
/// Picture: the PiP window floats over Settings showing the code,
/// and an active PiP session keeps the process running behind
/// Settings so the announcer/host sockets stay alive. This is the
/// native equivalent: an AVSampleBufferDisplayLayer fed with
/// rendered status/code frames, wrapped in an
/// AVPictureInPictureController (iOS 15+ ContentSource), plus a
/// silent looping audio track under a .playback audio session as a
/// second keep-alive. PiP requires the `audio` background mode in
/// Info.plist (declared there and in project.yml); if the packaging
/// step ever drops that, PiP start fails, we log it, and the local
/// notification remains as the fallback.
///
/// Compile-safety notes: only long-stable AVKit/AVFoundation/
/// CoreMedia APIs are used, all state is touched on the main queue,
/// and every failure path degrades to "no PiP" instead of crashing.
public final class PairingPictureInPicture: NSObject {

    /// Called on the main queue when PiP starts/stops or fails, so
    /// the UI can show whether the floating window is live.
    public var onStateChange: ((Bool, String) -> Void)?

    /// The view that hosts the display layer inline (in the Pair
    /// screen). PiP can only start from a layer that is in a window,
    /// so this view must be on screen when pairing starts.
    public let hostView: PairingPiPHostView

    private let displayLayer = AVSampleBufferDisplayLayer()
    private var controller: AVPictureInPictureController?
    private var timebase: CMTimebase?
    private var frameTimer: Timer?
    private var silentPlayer: AVAudioPlayer?
    private var possibleObservation: NSKeyValueObservation?

    private var headline: String = "NovaForge pairing"
    private var bigText: String = ""
    private var detail: String =
        "Open Settings, then Developer Mode, then Pair with NovaForge"
    private var wantsPiP: Bool = false
    private var startAttempts: Int = 0
    /// Last frame rendered in the foreground (BGRA bytes +
    /// bytesPerRow). In the background we re-enqueue these bytes
    /// instead of drawing: UIGraphics/CoreGraphics rendering
    /// while backgrounded can produce black frames and GPU use
    /// in the background gets the process killed. The code is
    /// pre-issued in the foreground, so the cached frame already
    /// shows it.
    private var cachedFrame: Data?
    private var cachedBytesPerRow: Int = 0
    private var cachedTextKey: String = ""
    private var framesEnqueued: Int = 0
    private var frameTick: Int = 0
    private var audioObserverInstalled: Bool = false
    private var lastPTS: CMTime = CMTime.invalid

    public private(set) var isActive: Bool = false
    public private(set) var lastError: String = ""

    public override init() {
        hostView = PairingPiPHostView()
        super.init()
        hostView.displayLayer = displayLayer
        displayLayer.videoGravity = .resizeAspect
        displayLayer.backgroundColor =
            UIColor(red: 0.05, green: 0.07, blue: 0.14, alpha: 1).cgColor
        setUpTimebase()
    }

    public static var isSupported: Bool {
        AVPictureInPictureController.isPictureInPictureSupported()
    }

    // MARK: - Public control (main queue)

    /// Update what the PiP window (and the inline preview) shows.
    public func update(headline: String, bigText: String, detail: String) {
        let apply: () -> Void = { [weak self] in
            guard let self = self else { return }
            self.headline = headline
            self.bigText = bigText
            self.detail = detail
            self.renderFrame()
        }
        if Thread.isMainThread { apply() }
        else { DispatchQueue.main.async(execute: apply) }
    }

    /// Start keep-alive + PiP. Call from the foreground (the Start
    /// Pairing tap), with the host view on screen.
    public func start() {
        let apply: () -> Void = { [weak self] in
            guard let self = self else { return }
            self.wantsPiP = true
            self.startAttempts = 0
            self.framesEnqueued = 0
            self.lastPTS = CMTime.invalid
            self.displayLayer.flush()
            if let timebase = self.timebase {
                CMTimebaseSetAnchorTime(
                    timebase, timebaseTime: CMTime.zero,
                    immediateSourceTime: CMClockGetTime(
                        CMClockGetHostTimeClock()))
                CMTimebaseSetRate(timebase, rate: 1.0)
            }
            self.lastError = ""
            self.startSilentAudio()
            self.startFrameTimer()
            self.hostView.layoutIfNeeded()
            self.renderFrame()
            let modes: [String] = (Bundle.main.object(
                forInfoDictionaryKey: "UIBackgroundModes")
                as? [String]) ?? []
            NovaLog.log("pip: background modes in packaged "
                + "Info.plist: "
                + (modes.isEmpty ? "NONE" : modes.joined(separator: ",")))
            guard Self.isSupported else {
                self.lastError =
                    "Picture in Picture is not supported on this device"
                NovaLog.log("pip: \(self.lastError)")
                self.onStateChange?(false, self.lastError)
                return
            }
            // Fresh controller every run: a controller left over
            // from a failed attempt can keep reporting
            // isPictureInPicturePossible == false.
            self.possibleObservation?.invalidate()
            self.possibleObservation = nil
            let source = AVPictureInPictureController.ContentSource(
                sampleBufferDisplayLayer: self.displayLayer,
                playbackDelegate: self)
            let pip = AVPictureInPictureController(
                contentSource: source)
            pip.delegate = self
            // Also float automatically when the user leaves the
            // app for Settings, even if the explicit start below
            // raced the first frames.
            pip.canStartPictureInPictureAutomaticallyFromInline = true
            self.controller = pip
            self.possibleObservation = pip.observe(
                \.isPictureInPicturePossible,
                options: [.initial, .new]) { [weak self] controller, _ in
                DispatchQueue.main.async {
                    guard let self = self, self.wantsPiP else { return }
                    NovaLog.log("pip: isPictureInPicturePossible = "
                        + "\(controller.isPictureInPicturePossible)")
                    if controller.isPictureInPicturePossible {
                        self.tryStartPictureInPicture()
                    }
                }
            }
            NovaLog.log("pip: host in window: "
                + "\(self.hostView.window != nil), frame: "
                + "\(self.hostView.bounds), possible: "
                + "\(pip.isPictureInPicturePossible)")
            // Give the layer a few frames + a layout pass in its
            // window before asking for PiP; starting in the same
            // runloop turn as the tap often fails silently.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
                [weak self] in
                self?.tryStartPictureInPicture()
            }
        }
        if Thread.isMainThread { apply() }
        else { DispatchQueue.main.async(execute: apply) }
    }

    /// Stop PiP + keep-alive (pairing ended or was cancelled).
    public func stop() {
        let apply: () -> Void = { [weak self] in
            guard let self = self else { return }
            self.wantsPiP = false
            self.possibleObservation?.invalidate()
            self.possibleObservation = nil
            self.frameTimer?.invalidate()
            self.frameTimer = nil
            if let pip = self.controller, pip.isPictureInPictureActive {
                pip.stopPictureInPicture()
            }
            self.silentPlayer?.stop()
            self.silentPlayer = nil
            try? AVAudioSession.sharedInstance().setActive(
                false, options: [.notifyOthersOnDeactivation])
            if self.isActive {
                self.isActive = false
                self.onStateChange?(false, "")
            }
        }
        if Thread.isMainThread { apply() }
        else { DispatchQueue.main.async(execute: apply) }
    }

    private func tryStartPictureInPicture() {
        guard wantsPiP, let pip = controller else { return }
        if pip.isPictureInPictureActive { return }
        if pip.isPictureInPicturePossible {
            NovaLog.log("pip: starting Picture in Picture")
            pip.startPictureInPicture()
        } else if startAttempts < 20 {
            // The layer may need more frames / the window may not be
            // ready yet. Retry for a few seconds; the automatic
            // inline start is the second chance when the user
            // switches to Settings.
            startAttempts += 1
            renderFrame()
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                [weak self] in
                self?.tryStartPictureInPicture()
            }
        } else {
            let modes: [String] = (Bundle.main.object(
                forInfoDictionaryKey: "UIBackgroundModes")
                as? [String]) ?? []
            lastError = modes.contains("audio")
                ? "Floating window could not start. "
                    + "Your code is shown above — note it before "
                    + "opening Settings."
                : "Floating window unavailable (packaged app is "
                    + "missing the audio background mode). Your "
                    + "code is shown above — note it before "
                    + "opening Settings."
            NovaLog.log("pip: could not start; background modes: "
                + (modes.isEmpty ? "NONE" : modes.joined(separator: ",")))
            onStateChange?(false, lastError)
        }
    }

    /// Render one frame into the inline preview (Pair screen
    /// appearing), so the preview shows text even before pairing
    /// starts instead of a black box.
    public func renderPreview() {
        if Thread.isMainThread { renderFrame() }
        else { DispatchQueue.main.async { [weak self] in
            self?.renderFrame()
        } }
    }

    // MARK: - Timebase + frames

    private func setUpTimebase() {
        var created: CMTimebase?
        let status: OSStatus = CMTimebaseCreateWithSourceClock(
            allocator: kCFAllocatorDefault,
            sourceClock: CMClockGetHostTimeClock(),
            timebaseOut: &created)
        guard status == noErr, let timebase = created else {
            NovaLog.log("pip: could not create timebase (\(status))")
            return
        }
        CMTimebaseSetAnchorTime(
            timebase, timebaseTime: CMTime.zero,
            immediateSourceTime: CMClockGetTime(CMClockGetHostTimeClock()))
        CMTimebaseSetRate(timebase, rate: 1.0)
        self.timebase = timebase
        displayLayer.controlTimebase = timebase
    }

    private func startFrameTimer() {
        frameTimer?.invalidate()
        // 2 fps is plenty for a code display and keeps the sample
        // buffer pipeline (and therefore PiP) fed.
        let timer = Timer(timeInterval: 0.5, repeats: true) {
            [weak self] _ in
            self?.renderFrame()
        }
        RunLoop.main.add(timer, forMode: .common)
        frameTimer = timer
    }

    /// Render the current headline/code/detail into one BGRA frame
    /// and enqueue it. Main queue only.
    private func renderFrame() {
        let width: Int = 640
        let height: Int = 360
        let size = CGSize(width: CGFloat(width), height: CGFloat(height))
        let textKey: String = headline + "|" + bigText + "|" + detail
        let inForeground: Bool =
            UIApplication.shared.applicationState == .active
        // Only draw when the text changed and we are in the
        // foreground; otherwise reuse the cached bytes.
        var freshImage: CGImage?
        if inForeground && (textKey != cachedTextKey
                            || cachedFrame == nil) {
            freshImage = renderImage(size: size).cgImage
        }
        if freshImage == nil && cachedFrame == nil && !inForeground {
            // Nothing cached yet and drawing in the background is
            // what made the window black; wait for foreground.
            return
        }

        // IOSurface-backed buffers are required for the PiP
        // window (a different process) to see the pixels at all;
        // without this the inline preview can work while the
        // floating window stays black.
        let attrs: [String: Any] = [
            kCVPixelBufferCGImageCompatibilityKey as String: true,
            kCVPixelBufferCGBitmapContextCompatibilityKey as String: true,
            kCVPixelBufferIOSurfacePropertiesKey as String:
                [String: Any](),
            kCVPixelBufferMetalCompatibilityKey as String: true,
        ]
        var pixelBuffer: CVPixelBuffer?
        let created: CVReturn = CVPixelBufferCreate(
            kCFAllocatorDefault, width, height,
            kCVPixelFormatType_32BGRA, attrs as CFDictionary,
            &pixelBuffer)
        guard created == kCVReturnSuccess, let buffer = pixelBuffer
        else { return }

        CVPixelBufferLockBaseAddress(buffer, [])
        let base: UnsafeMutableRawPointer? =
            CVPixelBufferGetBaseAddress(buffer)
        let bytesPerRow: Int = CVPixelBufferGetBytesPerRow(buffer)
        if let cgImage = freshImage, let base = base,
           let context = CGContext(
               data: base, width: width, height: height,
               bitsPerComponent: 8, bytesPerRow: bytesPerRow,
               space: CGColorSpaceCreateDeviceRGB(),
               bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue
                   | CGBitmapInfo.byteOrder32Little.rawValue) {
            // CGContext origin is bottom-left; the UIImage was drawn
            // top-left, so flip while drawing it in.
            context.translateBy(x: 0, y: CGFloat(height))
            context.scaleBy(x: 1, y: -1)
            context.draw(cgImage, in: CGRect(origin: .zero, size: size))
            // Cache the BGRA bytes for background re-enqueue.
            cachedFrame = Data(bytes: base,
                               count: bytesPerRow * height)
            cachedBytesPerRow = bytesPerRow
            cachedTextKey = textKey
        } else if let base = base, let cached = cachedFrame {
            // Background path: plain memcpy of the foreground
            // frame, no graphics drawing at all.
            let rows: Int = min(height,
                                cached.count / max(1, cachedBytesPerRow))
            cached.withUnsafeBytes { raw in
                guard let src: UnsafeRawPointer = raw.baseAddress
                else { return }
                var row: Int = 0
                while row < rows {
                    (base + row * bytesPerRow).copyMemory(
                        from: src + row * cachedBytesPerRow,
                        byteCount: min(bytesPerRow,
                                       cachedBytesPerRow))
                    row += 1
                }
            }
        }
        // Flip one corner pixel every frame (the original canvas
        // stream did exactly this at 4 fps): a PiP stream of
        // byte-identical static frames can be treated by iOS as
        // paused, which removes the keep-alive.
        frameTick += 1
        if let base = base, bytesPerRow >= 4 {
            let corner = base.assumingMemoryBound(to: UInt8.self)
            corner[0] = (frameTick % 2 == 0) ? 0x10 : 0x11
        }
        CVPixelBufferUnlockBaseAddress(buffer, [])

        var format: CMVideoFormatDescription?
        let formatStatus: OSStatus =
            CMVideoFormatDescriptionCreateForImageBuffer(
                allocator: kCFAllocatorDefault, imageBuffer: buffer,
                formatDescriptionOut: &format)
        guard formatStatus == noErr, let formatDescription = format
        else { return }

        var now: CMTime = timebase.map { CMTimebaseGetTime($0) }
            ?? CMClockGetTime(CMClockGetHostTimeClock())
        if lastPTS.isValid
            && CMTimeCompare(now, lastPTS) <= 0 {
            now = CMTimeAdd(lastPTS,
                            CMTime(value: 1, timescale: 2))
        }
        lastPTS = now
        var timing = CMSampleTimingInfo(
            duration: CMTime(value: 1, timescale: 2),
            presentationTimeStamp: now,
            decodeTimeStamp: CMTime.invalid)
        var sample: CMSampleBuffer?
        let sampleStatus: OSStatus =
            CMSampleBufferCreateReadyWithImageBuffer(
                allocator: kCFAllocatorDefault, imageBuffer: buffer,
                formatDescription: formatDescription,
                sampleTiming: &timing, sampleBufferOut: &sample)
        guard sampleStatus == noErr, let sampleBuffer = sample
        else { return }

        // Live frames must show now, not at their PTS on a
        // timebase that may have drifted — without this the
        // inline preview can stay a black box.
        CMSetAttachment(
            sampleBuffer,
            key: kCMSampleAttachmentKey_DisplayImmediately,
            value: kCFBooleanTrue,
            attachmentMode: kCMAttachmentMode_ShouldPropagate)
        if displayLayer.status == .failed {
            NovaLog.log("pip: display layer failed "
                + "(\(String(describing: displayLayer.error))); "
                + "flushing")
            displayLayer.flush()
            lastPTS = CMTime.invalid
            return
        }
        guard displayLayer.isReadyForMoreMediaData else {
            if framesEnqueued % 20 == 0 {
                NovaLog.log("pip: layer not ready for more data "
                    + "(enqueued \(framesEnqueued), status "
                    + "\(String(describing: displayLayer.status)))")
            }
            return
        }
        displayLayer.enqueue(sampleBuffer)
        framesEnqueued += 1
        if framesEnqueued == 1 || framesEnqueued % 20 == 0 {
            NovaLog.log("pip: frame enqueued #\(framesEnqueued) "
                + "(foreground \(inForeground), cached "
                + "\(freshImage == nil))")
        }
        if framesEnqueued % 10 == 0 {
            // Keep-alive heartbeat: if the process dies in the
            // background, the last heartbeat shows whether audio
            // was really playing, how much background time iOS
            // said remained, and whether memory was collapsing
            // (jetsam) or healthy (suspension/kill).
            let session = AVAudioSession.sharedInstance()
            let bg: Double =
                UIApplication.shared.backgroundTimeRemaining
            let bgText: String = bg > 1_000_000
                ? "unlimited" : String(format: "%.0fs", bg)
            let availMB: Int =
                Int(os_proc_available_memory() / (1024 * 1024))
            NovaLog.log("pip: heartbeat #\(framesEnqueued) "
                + "appState \(UIApplication.shared.applicationState.rawValue) "
                + "pipActive \(controller?.isPictureInPictureActive ?? false) "
                + "audioPlaying \(silentPlayer?.isPlaying ?? false) "
                + "audioTime "
                + "\(String(format: "%.1f", silentPlayer?.currentTime ?? -1)) "
                + "otherAudio \(session.isOtherAudioPlaying) "
                + "bgRemaining \(bgText) availMem \(availMB)MB")
        }
    }

    private func renderImage(size: CGSize) -> UIImage {
        let format = UIGraphicsImageRendererFormat.default()
        format.opaque = true
        format.scale = 1
        let renderer = UIGraphicsImageRenderer(size: size,
                                               format: format)
        return renderer.image { _ in
            UIColor(red: 0.05, green: 0.07, blue: 0.14, alpha: 1)
                .setFill()
            UIRectFill(CGRect(origin: .zero, size: size))

            let center = NSMutableParagraphStyle()
            center.alignment = .center
            center.lineBreakMode = .byWordWrapping

            let headlineAttrs: [NSAttributedString.Key: Any] = [
                .font: UIFont.systemFont(ofSize: 34, weight: .semibold),
                .foregroundColor: UIColor.white,
                .paragraphStyle: center,
            ]
            headline.draw(
                in: CGRect(x: 24, y: 28, width: size.width - 48,
                           height: 84),
                withAttributes: headlineAttrs)

            if !bigText.isEmpty {
                let codeAttrs: [NSAttributedString.Key: Any] = [
                    .font: UIFont.monospacedDigitSystemFont(
                        ofSize: 110, weight: .bold),
                    .foregroundColor: UIColor(
                        red: 0.45, green: 0.85, blue: 1.0, alpha: 1),
                    .paragraphStyle: center,
                ]
                bigText.draw(
                    in: CGRect(x: 24, y: 118, width: size.width - 48,
                               height: 140),
                    withAttributes: codeAttrs)
            }

            let detailAttrs: [NSAttributedString.Key: Any] = [
                .font: UIFont.systemFont(ofSize: 27, weight: .regular),
                .foregroundColor: UIColor(
                    red: 0.85, green: 0.88, blue: 0.95, alpha: 1),
                .paragraphStyle: center,
            ]
            detail.draw(
                in: CGRect(x: 32, y: size.height - 104,
                           width: size.width - 64, height: 88),
                withAttributes: detailAttrs)
        }
    }

    // MARK: - Silent audio keep-alive

    /// A looping silent track under a .playback session: the second
    /// keep-alive (the original used a silent sound + PiP together).
    /// Only runs while pairing; stopped in `stop()`.
    private func startSilentAudio() {
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .moviePlayback,
                                    options: [.mixWithOthers])
            try session.setActive(true)
        } catch {
            NovaLog.log("pip: audio session failed: \(error)")
            return
        }
        if silentPlayer == nil {
            do {
                let player = try AVAudioPlayer(
                    data: Self.silentWAVData(seconds: 2))
                player.numberOfLoops = -1
                player.volume = 0.01
                player.prepareToPlay()
                silentPlayer = player
            } catch {
                NovaLog.log("pip: silent audio failed: \(error)")
                return
            }
        }
        if !audioObserverInstalled {
            audioObserverInstalled = true
            NotificationCenter.default.addObserver(
                forName: AVAudioSession.interruptionNotification,
                object: nil, queue: .main) { [weak self] note in
                guard let self = self, self.wantsPiP else { return }
                let typeValue: UInt = (note.userInfo?[
                    AVAudioSessionInterruptionTypeKey] as? NSNumber)?
                    .uintValue ?? 0
                NovaLog.log("pip: audio interruption type "
                    + "\(typeValue)")
                if typeValue
                    == AVAudioSession.InterruptionType.ended.rawValue {
                    try? AVAudioSession.sharedInstance()
                        .setActive(true)
                    self.silentPlayer?.play()
                }
            }
        }
        let started: Bool = silentPlayer?.play() ?? false
        let session = AVAudioSession.sharedInstance()
        NovaLog.log("pip: silent audio play() \(started), "
            + "isPlaying \(silentPlayer?.isPlaying ?? false), "
            + "duration "
            + "\(String(format: "%.1f", silentPlayer?.duration ?? -1))s, "
            + "category \(session.category.rawValue), "
            + "mode \(session.mode.rawValue), "
            + "otherAudio \(session.isOtherAudioPlaying)")
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
            [weak self] in
            guard let self = self, self.wantsPiP else { return }
            NovaLog.log("pip: silent audio after 1s isPlaying "
                + "\(self.silentPlayer?.isPlaying ?? false), "
                + "time "
                + "\(String(format: "%.2f", self.silentPlayer?.currentTime ?? -1))")
            if self.silentPlayer?.isPlaying != true {
                self.silentPlayer?.play()
            }
        }
    }

    /// 16-bit stereo PCM WAV of near-silence at 44.1 kHz, built in
    /// code so no audio asset has to ship in the zip. Standard
    /// rate/channels with a 1-LSB signal: an 8 kHz mono track of
    /// pure digital silence can be treated as not really playing.
    private static func silentWAVData(seconds: Int) -> Data {
        let sampleRate: Int = 44100
        let channels: Int = 2
        let samples: Int = sampleRate * seconds
        let dataBytes: Int = samples * channels * 2
        var data = Data()
        func appendText(_ text: String) {
            data.append(Data(text.utf8))
        }
        func append32(_ value: UInt32) {
            var little: UInt32 = value.littleEndian
            withUnsafeBytes(of: &little) { data.append(contentsOf: $0) }
        }
        func append16(_ value: UInt16) {
            var little: UInt16 = value.littleEndian
            withUnsafeBytes(of: &little) { data.append(contentsOf: $0) }
        }
        appendText("RIFF")
        append32(UInt32(36 + dataBytes))
        appendText("WAVE")
        appendText("fmt ")
        append32(16)                 // fmt chunk size
        append16(1)                  // PCM
        append16(UInt16(channels))
        append32(UInt32(sampleRate))
        append32(UInt32(sampleRate * channels * 2))  // byte rate
        append16(UInt16(channels * 2))  // block align
        append16(16)                 // bits per sample
        appendText("data")
        append32(UInt32(dataBytes))
        // 1-LSB alternating signal: inaudible, but not digital zero.
        var pcm = Data(count: dataBytes)
        pcm.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            let words = base.assumingMemoryBound(to: Int16.self)
            var i: Int = 0
            while i < samples * channels {
                words[i] = (i % 2 == 0) ? 1 : -1
                i += 1
            }
        }
        data.append(pcm)
        return data
    }
}

// MARK: - PiP delegate

extension PairingPictureInPicture: AVPictureInPictureControllerDelegate {
    public func pictureInPictureControllerDidStartPictureInPicture(
        _ pictureInPictureController: AVPictureInPictureController) {
        isActive = true
        NovaLog.log("pip: Picture in Picture is live over Settings")
        onStateChange?(true, "")
    }

    public func pictureInPictureController(
        _ pictureInPictureController: AVPictureInPictureController,
        failedToStartPictureInPictureWithError error: Error) {
        isActive = false
        lastError = "Picture in Picture failed to start: \(error)"
        NovaLog.log("pip: \(lastError)")
        onStateChange?(false, lastError)
    }

    public func pictureInPictureControllerDidStopPictureInPicture(
        _ pictureInPictureController: AVPictureInPictureController) {
        isActive = false
        NovaLog.log("pip: Picture in Picture stopped")
        onStateChange?(false, "")
    }

    public func pictureInPictureController(
        _ pictureInPictureController: AVPictureInPictureController,
        restoreUserInterfaceForPictureInPictureStopWithCompletionHandler
            completionHandler: @escaping (Bool) -> Void) {
        completionHandler(true)
    }
}

// MARK: - Sample-buffer playback delegate

extension PairingPictureInPicture:
    AVPictureInPictureSampleBufferPlaybackDelegate {
    public func pictureInPictureController(
        _ pictureInPictureController: AVPictureInPictureController,
        setPlaying playing: Bool) {
        // The code display is effectively live; keep the timebase
        // running even if the user taps pause in the PiP window, so
        // frames keep flowing and the process stays alive.
        NovaLog.log("pip: setPlaying \(playing)")
        if let timebase = timebase {
            CMTimebaseSetRate(timebase, rate: 1.0)
        }
        if wantsPiP && silentPlayer?.isPlaying != true {
            silentPlayer?.play()
        }
    }

    public func pictureInPictureControllerTimeRangeForPlayback(
        _ pictureInPictureController: AVPictureInPictureController)
        -> CMTimeRange {
        // Live content.
        CMTimeRange(start: CMTime.zero, duration: CMTime.positiveInfinity)
    }

    public func
        pictureInPictureControllerShouldProhibitBackgroundAudioPlayback(
            _ pictureInPictureController: AVPictureInPictureController)
        -> Bool {
        false
    }

    public func pictureInPictureControllerIsPlaybackPaused(
        _ pictureInPictureController: AVPictureInPictureController)
        -> Bool {
        false
    }

    public func pictureInPictureController(
        _ pictureInPictureController: AVPictureInPictureController,
        didTransitionToRenderSize newRenderSize: CMVideoDimensions) {
        renderFrame()
    }

    public func pictureInPictureController(
        _ pictureInPictureController: AVPictureInPictureController,
        skipByInterval skipInterval: CMTime,
        completion completionHandler: @escaping () -> Void) {
        completionHandler()
    }
}

// MARK: - Inline host view

/// Hosts the sample-buffer display layer in the Pair screen (the
/// inline preview the user sees before PiP floats). The layer must
/// be in a window for PiP to start.
public final class PairingPiPHostView: UIView {
    public var displayLayer: AVSampleBufferDisplayLayer? {
        didSet {
            oldValue?.removeFromSuperlayer()
            if let displayLayer = displayLayer {
                layer.addSublayer(displayLayer)
                setNeedsLayout()
            }
        }
    }

    public override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = UIColor(
            red: 0.05, green: 0.07, blue: 0.14, alpha: 1)
    }

    public required init?(coder: NSCoder) {
        super.init(coder: coder)
        backgroundColor = UIColor(
            red: 0.05, green: 0.07, blue: 0.14, alpha: 1)
    }

    public override func layoutSubviews() {
        super.layoutSubviews()
        displayLayer?.frame = bounds
    }
}
