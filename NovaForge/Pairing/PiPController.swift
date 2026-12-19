import AVKit
import UIKit
import SwiftUI

/// A floating Picture-in-Picture window that shows the pairing steps and the code over Settings,
/// like the PiP in the Python tool. Frames are drawn by us and fed to an AVSampleBufferDisplayLayer.
final class PiPController: NSObject, AVPictureInPictureControllerDelegate, AVPictureInPictureSampleBufferPlaybackDelegate {
    static let shared = PiPController()

    struct Content { var title = "NovaForge"; var big = "Ready"; var sub = "" }

    let layer = AVSampleBufferDisplayLayer()
    var onLog: ((String) -> Void)?

    private var pip: AVPictureInPictureController?
    private var possibleObs: NSKeyValueObservation?
    private var timer: DispatchSourceTimer?
    private var wantStart = false
    private var content = Content()
    private let width = 640, height = 360

    override init() {
        super.init()
        layer.videoGravity = .resizeAspect
        var tb: CMTimebase?
        CMTimebaseCreateWithSourceClock(allocator: kCFAllocatorDefault, sourceClock: CMClockGetHostTimeClock(), timebaseOut: &tb)
        if let tb {
            layer.controlTimebase = tb
            CMTimebaseSetTime(tb, time: CMClockGetTime(CMClockGetHostTimeClock()))
            CMTimebaseSetRate(tb, rate: 1)
        }
    }

    var isSupported: Bool { AVPictureInPictureController.isPictureInPictureSupported() }
    var isActive: Bool { pip?.isPictureInPictureActive ?? false }

    // MARK: control

    func show(title: String = "NovaForge", big: String, sub: String = "") {
        content = Content(title: title, big: big, sub: sub)
        render()
    }

    /// Start drawing frames and open the window (call while the app is in front).
    func begin() {
        guard isSupported else { onLog?("PiP is not supported on this device"); return }
        if pip == nil {
            let source = AVPictureInPictureController.ContentSource(sampleBufferDisplayLayer: layer, playbackDelegate: self)
            let c = AVPictureInPictureController(contentSource: source)
            c.delegate = self
            // Automatic start is enabled in begin() only, while pairing
            // is actually running. Leaving it on afterwards makes iOS
            // pop the PiP window up every time the user goes Home.
            c.canStartPictureInPictureAutomaticallyFromInline = false
            possibleObs = c.observe(\.isPictureInPicturePossible, options: [.new]) { [weak self] _, change in
                if change.newValue == true { DispatchQueue.main.async { self?.tryStart() } }
            }
            pip = c
        }
        pip?.canStartPictureInPictureAutomaticallyFromInline = true
        wantStart = true
        startTimer()
        render()
        tryStart()
    }

    func end(after delay: TimeInterval = 0) {
        wantStart = false
        // Stop iOS from auto-starting PiP when the user goes Home
        // after pairing has finished; an already-open window still
        // closes after the delay below.
        pip?.canStartPictureInPictureAutomaticallyFromInline = false
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self, !self.wantStart else { return }
            self.pip?.stopPictureInPicture()
            self.timer?.cancel(); self.timer = nil
        }
    }

    private func tryStart() {
        guard wantStart, let pip, pip.isPictureInPicturePossible, !pip.isPictureInPictureActive else { return }
        pip.startPictureInPicture()
    }

    private func startTimer() {
        guard timer == nil else { return }
        let t = DispatchSource.makeTimerSource(queue: .main)
        t.schedule(deadline: .now(), repeating: .milliseconds(500))
        t.setEventHandler { [weak self] in self?.render() }
        t.resume(); timer = t
    }

    // MARK: drawing

    private func render() {
        guard let pb = makePixelBuffer() else { return }
        var fmt: CMVideoFormatDescription?
        CMVideoFormatDescriptionCreateForImageBuffer(allocator: nil, imageBuffer: pb, formatDescriptionOut: &fmt)
        guard let fmt else { return }
        var timing = CMSampleTimingInfo(duration: .invalid,
                                        presentationTimeStamp: CMClockGetTime(CMClockGetHostTimeClock()),
                                        decodeTimeStamp: .invalid)
        var sample: CMSampleBuffer?
        CMSampleBufferCreateReadyWithImageBuffer(allocator: nil, imageBuffer: pb, formatDescription: fmt,
                                                 sampleTiming: &timing, sampleBufferOut: &sample)
        guard let sample else { return }
        if let arr = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: true), CFArrayGetCount(arr) > 0 {
            let d = unsafeBitCast(CFArrayGetValueAtIndex(arr, 0), to: CFMutableDictionary.self)
            CFDictionarySetValue(d, Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(),
                                 Unmanaged.passUnretained(kCFBooleanTrue).toOpaque())
        }
        if layer.status == .failed { layer.flush() }
        layer.enqueue(sample)
    }

    private func makePixelBuffer() -> CVPixelBuffer? {
        var pb: CVPixelBuffer?
        let attrs: [String: Any] = [kCVPixelBufferCGImageCompatibilityKey as String: true,
                                    kCVPixelBufferCGBitmapContextCompatibilityKey as String: true,
                                    kCVPixelBufferIOSurfacePropertiesKey as String: [String: Any]()]
        guard CVPixelBufferCreate(nil, width, height, kCVPixelFormatType_32BGRA, attrs as CFDictionary, &pb) == kCVReturnSuccess,
              let pb else { return nil }
        CVPixelBufferLockBaseAddress(pb, [])
        defer { CVPixelBufferUnlockBaseAddress(pb, []) }
        guard let ctx = CGContext(data: CVPixelBufferGetBaseAddress(pb), width: width, height: height, bitsPerComponent: 8,
                                  bytesPerRow: CVPixelBufferGetBytesPerRow(pb), space: CGColorSpaceCreateDeviceRGB(),
                                  bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue)
        else { return nil }

        ctx.translateBy(x: 0, y: CGFloat(height)); ctx.scaleBy(x: 1, y: -1)   // UIKit orientation
        UIGraphicsPushContext(ctx)
        draw(CGRect(x: 0, y: 0, width: width, height: height))
        UIGraphicsPopContext()
        return pb
    }

    private func draw(_ r: CGRect) {
        UIColor(red: 0.04, green: 0.05, blue: 0.08, alpha: 1).setFill(); UIRectFill(r)
        let accent = UIColor(red: 1.0, green: 0.72, blue: 0.54, alpha: 1)
        let style = NSMutableParagraphStyle(); style.alignment = .center; style.lineBreakMode = .byWordWrapping

        func text(_ s: String, _ size: CGFloat, _ weight: UIFont.Weight, _ color: UIColor, _ rect: CGRect, mono: Bool = false) {
            let font = mono ? UIFont.monospacedSystemFont(ofSize: size, weight: weight) : UIFont.systemFont(ofSize: size, weight: weight)
            (s as NSString).draw(in: rect, withAttributes: [.font: font, .foregroundColor: color, .paragraphStyle: style])
        }
        text(content.title.uppercased(), 26, .semibold, UIColor.white.withAlphaComponent(0.6), CGRect(x: 20, y: 22, width: r.width - 40, height: 34))
        let isCode = content.big.allSatisfy { $0.isNumber || $0 == " " } && !content.big.isEmpty
        text(content.big, isCode ? 110 : 64, .bold, accent, CGRect(x: 10, y: isCode ? 95 : 120, width: r.width - 20, height: 130), mono: isCode)
        text(content.sub, 26, .regular, UIColor.white.withAlphaComponent(0.85), CGRect(x: 30, y: 255, width: r.width - 60, height: 90))
    }

    // MARK: AVPictureInPictureSampleBufferPlaybackDelegate (live content: never paused)

    func pictureInPictureController(_ c: AVPictureInPictureController, setPlaying playing: Bool) {}
    func pictureInPictureControllerTimeRangeForPlayback(_ c: AVPictureInPictureController) -> CMTimeRange {
        CMTimeRange(start: .zero, duration: .positiveInfinity)
    }
    func pictureInPictureControllerIsPlaybackPaused(_ c: AVPictureInPictureController) -> Bool { false }
    func pictureInPictureController(_ c: AVPictureInPictureController, didTransitionToRenderSize newRenderSize: CMVideoDimensions) {}
    func pictureInPictureController(_ c: AVPictureInPictureController, skipByInterval skipInterval: CMTime,
                                    completion completionHandler: @escaping () -> Void) { completionHandler() }

    // MARK: AVPictureInPictureControllerDelegate

    func pictureInPictureControllerDidStartPictureInPicture(_ c: AVPictureInPictureController) { onLog?("PiP window opened") }
    func pictureInPictureController(_ c: AVPictureInPictureController, failedToStartPictureInPictureWithError error: Error) {
        onLog?("PiP could not start: \(error.localizedDescription)")
    }
}

// MARK: SwiftUI preview (the layer must be on screen for PiP to be possible)

final class PiPLayerView: UIView {
    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .black
        let l = PiPController.shared.layer
        l.removeFromSuperlayer(); layer.addSublayer(l); l.frame = bounds
    }
    required init?(coder: NSCoder) { fatalError() }
    override func layoutSubviews() { super.layoutSubviews(); PiPController.shared.layer.frame = bounds }
}

struct PiPPreview: UIViewRepresentable {
    func makeUIView(context: Context) -> PiPLayerView { PiPLayerView() }
    func updateUIView(_ uiView: PiPLayerView, context: Context) {}
}
