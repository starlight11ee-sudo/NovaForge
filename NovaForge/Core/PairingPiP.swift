import AVKit
import CoreMedia
import CoreVideo
import Foundation
import UIKit

/// Picture in Picture pairing-code window, using the design from
/// the user's other Swift app where pairing + PiP worked with no
/// crash (adopted in v6.6 after our previous implementation died
/// ~17-22 s after the Pair tap in the background):
///
/// - One display layer and one PiP controller, created once and
///   reused across pairing runs (no fresh controller per run).
/// - The layer's control timebase is set ONCE at init: host clock,
///   anchored to host time now, rate 1. It is never re-anchored,
///   re-rated, or flushed on start.
/// - A DispatchSourceTimer on the main queue renders every 500 ms.
///   Every render draws a FRESH 640x360 BGRA IOSurface pixel
///   buffer with CGContext + UIGraphicsPushContext, including
///   while backgrounded (no cached-frame reuse, no corner-pixel
///   trick, no foreground-only drawing).
/// - Sample timing: duration invalid, PTS = host clock now,
///   DisplayImmediately attachment set on the sample attachments
///   array. If the layer failed, flush it, then enqueue
///   unconditionally (no isReadyForMoreMediaData guard, no
///   dropped frames).
/// - Playback delegate is live semantics with setPlaying as a
///   no-op: it never touches the timebase rate or audio.
/// - Silent-audio keep-alive is separate (KeepAlive.swift) and
///   runs together with PiP, started first at the Pair tap.
///
/// Requires the `audio` background mode in Info.plist.
public final class PairingPictureInPicture: NSObject,
    AVPictureInPictureControllerDelegate,
    AVPictureInPictureSampleBufferPlaybackDelegate {

    /// Called on the main queue when PiP starts/stops or fails, so
    /// the UI can show whether the floating window is live.
    public var onStateChange: ((Bool, String) -> Void)?

    /// The view that hosts the display layer inline (in the Pair
    /// screen). PiP can only start from a layer that is in a
    /// window, so this view must be on screen when pairing starts.
    public let hostView: PairingPiPHostView

    public private(set) var isActive: Bool = false
    public private(set) var lastError: String = ""

    private struct Content {
        var title: String = "NovaForge"
        var big: String = "Ready"
        var sub: String = ""
    }

    private let layer = AVSampleBufferDisplayLayer()
    private var controller: AVPictureInPictureController?
    private var possibleObservation: NSKeyValueObservation?
    private var timer: DispatchSourceTimer?
    private var wantStart: Bool = false
    private var content = Content()
    private var framesRendered: Int = 0
    private let width: Int = 640
    private let height: Int = 360

    public override init() {
        hostView = PairingPiPHostView()
        super.init()
        hostView.displayLayer = layer
        layer.videoGravity = .resizeAspect
        var timebase: CMTimebase?
        CMTimebaseCreateWithSourceClock(
            allocator: kCFAllocatorDefault,
            sourceClock: CMClockGetHostTimeClock(),
            timebaseOut: &timebase)
        if let timebase = timebase {
            layer.controlTimebase = timebase
            CMTimebaseSetTime(
                timebase,
                time: CMClockGetTime(CMClockGetHostTimeClock()))
            CMTimebaseSetRate(timebase, rate: 1)
        }
    }

    public static var isSupported: Bool {
        AVPictureInPictureController.isPictureInPictureSupported()
    }

    // MARK: - Public control (main queue)

    /// Update what the PiP window (and the inline preview) shows.
    public func update(headline: String, bigText: String,
                       detail: String) {
        let apply: () -> Void = { [weak self] in
            guard let self = self else { return }
            self.content = Content(
                title: headline,
                big: bigText.isEmpty ? headline : bigText,
                sub: detail)
            self.render()
        }
        if Thread.isMainThread { apply() }
        else { DispatchQueue.main.async(execute: apply) }
    }

    /// Start drawing frames and open the window. Call while the
    /// app is in front (the Pair tap), with the host view on
    /// screen. KeepAlive silent audio is started separately,
    /// first, by the caller.
    public func start() {
        let apply: () -> Void = { [weak self] in
            guard let self = self else { return }
            let modes: [String] = (Bundle.main.object(
                forInfoDictionaryKey: "UIBackgroundModes")
                as? [String]) ?? []
            NovaLog.log("pip: background modes in packaged "
                + "Info.plist: "
                + (modes.isEmpty ? "NONE"
                   : modes.joined(separator: ",")))
            guard Self.isSupported else {
                self.lastError =
                    "Picture in Picture is not supported on this device"
                NovaLog.log("pip: \(self.lastError)")
                self.onStateChange?(false, self.lastError)
                return
            }
            self.lastError = ""
            if self.controller == nil {
                let source =
                    AVPictureInPictureController.ContentSource(
                        sampleBufferDisplayLayer: self.layer,
                        playbackDelegate: self)
                let pip = AVPictureInPictureController(
                    contentSource: source)
                pip.delegate = self
                pip.canStartPictureInPictureAutomaticallyFromInline =
                    true
                self.possibleObservation = pip.observe(
                    \.isPictureInPicturePossible,
                    options: [.new]) { [weak self] _, change in
                    if change.newValue == true {
                        DispatchQueue.main.async {
                            self?.tryStart()
                        }
                    }
                }
                self.controller = pip
            }
            self.wantStart = true
            self.startTimer()
            self.render()
            NovaLog.log("pip: host in window: "
                + "\(self.hostView.window != nil), frame: "
                + "\(self.hostView.bounds), possible: "
                + "\(self.controller?.isPictureInPicturePossible ?? false)")
            self.tryStart()
        }
        if Thread.isMainThread { apply() }
        else { DispatchQueue.main.async(execute: apply) }
    }

    /// Stop PiP, optionally after a delay so the final content
    /// (Paired / Failed) stays visible briefly, as in the proven
    /// design. A new start() within the delay cancels the stop.
    public func stop(after delay: TimeInterval = 0) {
        let apply: () -> Void = { [weak self] in
            guard let self = self else { return }
            self.wantStart = false
            DispatchQueue.main.asyncAfter(
                deadline: .now() + delay) { [weak self] in
                guard let self = self, !self.wantStart else {
                    return
                }
                self.controller?.stopPictureInPicture()
                self.timer?.cancel()
                self.timer = nil
                if self.isActive {
                    self.isActive = false
                    self.onStateChange?(false, "")
                }
                NovaLog.log("pip: stopped")
            }
        }
        if Thread.isMainThread { apply() }
        else { DispatchQueue.main.async(execute: apply) }
    }

    /// Render one frame into the inline preview (Pair screen
    /// appearing), so the preview shows text even before pairing
    /// starts instead of a black box.
    public func renderPreview() {
        if Thread.isMainThread { render() }
        else {
            DispatchQueue.main.async { [weak self] in
                self?.render()
            }
        }
    }

    private func tryStart() {
        guard wantStart, let pip = controller,
              pip.isPictureInPicturePossible,
              !pip.isPictureInPictureActive else { return }
        NovaLog.log("pip: starting Picture in Picture")
        pip.startPictureInPicture()
    }

    private func startTimer() {
        guard timer == nil else { return }
        let source = DispatchSource.makeTimerSource(queue: .main)
        source.schedule(deadline: .now(),
                        repeating: .milliseconds(500))
        source.setEventHandler { [weak self] in self?.render() }
        source.resume()
        timer = source
    }

    // MARK: - Drawing (fresh frame every render, proven design)

    private func render() {
        guard let pixelBuffer = makePixelBuffer() else { return }
        var format: CMVideoFormatDescription?
        CMVideoFormatDescriptionCreateForImageBuffer(
            allocator: nil, imageBuffer: pixelBuffer,
            formatDescriptionOut: &format)
        guard let formatDescription = format else { return }
        var timing = CMSampleTimingInfo(
            duration: .invalid,
            presentationTimeStamp:
                CMClockGetTime(CMClockGetHostTimeClock()),
            decodeTimeStamp: .invalid)
        var sample: CMSampleBuffer?
        CMSampleBufferCreateReadyWithImageBuffer(
            allocator: nil, imageBuffer: pixelBuffer,
            formatDescription: formatDescription,
            sampleTiming: &timing, sampleBufferOut: &sample)
        guard let sampleBuffer = sample else { return }
        if let attachments =
            CMSampleBufferGetSampleAttachmentsArray(
                sampleBuffer, createIfNecessary: true),
           CFArrayGetCount(attachments) > 0 {
            let dict = unsafeBitCast(
                CFArrayGetValueAtIndex(attachments, 0),
                to: CFMutableDictionary.self)
            CFDictionarySetValue(
                dict,
                Unmanaged.passUnretained(
                    kCMSampleAttachmentKey_DisplayImmediately)
                    .toOpaque(),
                Unmanaged.passUnretained(kCFBooleanTrue).toOpaque())
        }
        if layer.status == .failed {
            NovaLog.log("pip: display layer failed "
                + "(\(String(describing: layer.error))); flushing")
            layer.flush()
        }
        layer.enqueue(sampleBuffer)
        framesRendered += 1
        if framesRendered == 1 || framesRendered % 20 == 0 {
            NovaLog.log("pip: frame rendered #\(framesRendered) "
                + "appState "
                + "\(UIApplication.shared.applicationState.rawValue) "
                + "pipActive \(controller?.isPictureInPictureActive ?? false)")
        }
    }

    private func makePixelBuffer() -> CVPixelBuffer? {
        var pixelBuffer: CVPixelBuffer?
        let attrs: [String: Any] = [
            kCVPixelBufferCGImageCompatibilityKey as String: true,
            kCVPixelBufferCGBitmapContextCompatibilityKey as String:
                true,
            kCVPixelBufferIOSurfacePropertiesKey as String:
                [String: Any](),
        ]
        guard CVPixelBufferCreate(
                nil, width, height, kCVPixelFormatType_32BGRA,
                attrs as CFDictionary, &pixelBuffer)
                == kCVReturnSuccess,
              let buffer = pixelBuffer else { return nil }
        CVPixelBufferLockBaseAddress(buffer, [])
        defer { CVPixelBufferUnlockBaseAddress(buffer, []) }
        guard let context = CGContext(
            data: CVPixelBufferGetBaseAddress(buffer),
            width: width, height: height, bitsPerComponent: 8,
            bytesPerRow: CVPixelBufferGetBytesPerRow(buffer),
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo:
                CGImageAlphaInfo.premultipliedFirst.rawValue
                | CGBitmapInfo.byteOrder32Little.rawValue)
        else { return nil }
        // UIKit orientation.
        context.translateBy(x: 0, y: CGFloat(height))
        context.scaleBy(x: 1, y: -1)
        UIGraphicsPushContext(context)
        draw(CGRect(x: 0, y: 0, width: width, height: height))
        UIGraphicsPopContext()
        return buffer
    }

    private func draw(_ rect: CGRect) {
        UIColor(red: 0.04, green: 0.05, blue: 0.08, alpha: 1)
            .setFill()
        UIRectFill(rect)
        let accent = UIColor(red: 0.45, green: 0.85, blue: 1.0,
                             alpha: 1)
        let style = NSMutableParagraphStyle()
        style.alignment = .center
        style.lineBreakMode = .byWordWrapping

        func text(_ string: String, _ size: CGFloat,
                  _ weight: UIFont.Weight, _ color: UIColor,
                  _ frame: CGRect, mono: Bool = false) {
            let font = mono
                ? UIFont.monospacedSystemFont(
                    ofSize: size, weight: weight)
                : UIFont.systemFont(ofSize: size, weight: weight)
            (string as NSString).draw(
                in: frame,
                withAttributes: [.font: font,
                                 .foregroundColor: color,
                                 .paragraphStyle: style])
        }

        text(content.title.uppercased(), 26, .semibold,
             UIColor.white.withAlphaComponent(0.6),
             CGRect(x: 20, y: 22, width: rect.width - 40,
                    height: 34))
        let isCode = !content.big.isEmpty
            && content.big.allSatisfy { $0.isNumber || $0 == " " }
        text(content.big, isCode ? 110 : 64, .bold, accent,
             CGRect(x: 10, y: isCode ? 95 : 120,
                    width: rect.width - 20, height: 130),
             mono: isCode)
        text(content.sub, 26, .regular,
             UIColor.white.withAlphaComponent(0.85),
             CGRect(x: 30, y: 255, width: rect.width - 60,
                    height: 90))
    }

    // MARK: - AVPictureInPictureSampleBufferPlaybackDelegate
    // Live content: never paused, setPlaying is a no-op.

    public func pictureInPictureController(
        _ pictureInPictureController: AVPictureInPictureController,
        setPlaying playing: Bool) {}

    public func pictureInPictureControllerTimeRangeForPlayback(
        _ pictureInPictureController: AVPictureInPictureController)
        -> CMTimeRange {
        CMTimeRange(start: .zero, duration: .positiveInfinity)
    }

    public func pictureInPictureControllerIsPlaybackPaused(
        _ pictureInPictureController: AVPictureInPictureController)
        -> Bool {
        false
    }

    public func pictureInPictureController(
        _ pictureInPictureController: AVPictureInPictureController,
        didTransitionToRenderSize newRenderSize: CMVideoDimensions) {}

    public func pictureInPictureController(
        _ pictureInPictureController: AVPictureInPictureController,
        skipByInterval skipInterval: CMTime,
        completion completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    // MARK: - AVPictureInPictureControllerDelegate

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
        lastError = "Floating window could not start. "
            + "Your code is shown above — note it before "
            + "opening Settings."
        NovaLog.log("pip: could not start: "
            + "\(error.localizedDescription)")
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

// MARK: - Inline host view

/// Hosts the sample-buffer display layer in the Pair screen (the
/// layer must be on screen for PiP to be possible).
public final class PairingPiPHostView: UIView {
    public var displayLayer: AVSampleBufferDisplayLayer? {
        didSet {
            oldValue?.removeFromSuperlayer()
            if let displayLayer = displayLayer {
                displayLayer.removeFromSuperlayer()
                layer.addSublayer(displayLayer)
                displayLayer.frame = bounds
                setNeedsLayout()
            }
        }
    }

    public override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .black
    }

    public required init?(coder: NSCoder) {
        super.init(coder: coder)
        backgroundColor = .black
    }

    public override func layoutSubviews() {
        super.layoutSubviews()
        displayLayer?.frame = bounds
    }
}
