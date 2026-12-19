import SwiftUI
import UIKit

/// Animated theme background effects, ported from the
/// Python UI (buildFx + the fx-* CSS): each theme has its
/// own effect over the artwork, plus two drifting mist
/// layers shared by every theme. Drawn in a single Canvas
/// driven by the caller's TimelineView, with seeded
/// pseudo-random particles so the layout is identical on
/// every frame (no reshuffling) and no per-particle views.
/// Decorative only: never intercepts taps.
struct ThemeEffectsView: View {
    let palette: Palette
    let time: Double
    let scheme: ColorScheme

    var body: some View {
        Canvas { context, size in
            var renderer = FxRenderer(context: context,
                                      size: size,
                                      time: time,
                                      palette: palette,
                                      scheme: scheme)
            renderer.draw()
        }
        .clipped()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

/// Deterministic linear congruential generator: the same
/// seed always yields the same particle layout.
private struct SeededRandom {
    private var state: UInt64

    init(seed: UInt64) {
        state = seed &* 6364136223846793005 &+ 1442695040888963407
    }

    mutating func next() -> Double {
        state = state &* 6364136223846793005 &+ 1442695040888963407
        let bits = (state >> 11) & 0x001F_FFFF_FFFF_FFFF
        return Double(bits) / 9007199254740992.0
    }

    mutating func range(_ lo: Double, _ hi: Double) -> Double {
        lo + next() * (hi - lo)
    }
}

private struct FxRenderer {
    var context: GraphicsContext
    let size: CGSize
    let time: Double
    let palette: Palette
    let scheme: ColorScheme

    private var w: Double { Double(size.width) }
    private var h: Double { Double(size.height) }
    /// Effects are dimmer in light mode so text and cards
    /// stay readable over the brighter artwork.
    private var alphaScale: Double { scheme == .dark ? 1.0 : 0.55 }
    private var ember: Color { Color(UIColor(hex: palette.ember)) }
    private var gold: Color { Color(UIColor(hex: palette.gold)) }
    /// White particles would vanish on the light artwork,
    /// so they turn blue-grey there.
    private var whiteish: Color {
        scheme == .dark
            ? Color.white
            : Color(red: 0.35, green: 0.47, blue: 0.72)
    }

    // MARK: Timing helpers

    private func frac(_ v: Double) -> Double { v - floor(v) }

    /// Progress 0...1 through a looping duration, offset by
    /// a per-particle phase (the CSS negative delays).
    private func cycle(_ duration: Double,
                       _ phase: Double) -> Double {
        frac(time / duration + phase)
    }

    /// Smooth 0 -> 1 -> 0 over one duration (CSS
    /// ease-in-out infinite alternate / twinkle).
    private func pulse(_ duration: Double,
                       _ phase: Double) -> Double {
        0.5 - 0.5 * cos(2 * Double.pi * cycle(duration, phase))
    }

    /// Piecewise-linear value through (progress, value)
    /// keyframes, like a CSS @keyframes opacity track.
    private func keyValue(_ p: Double,
                          _ points: [(Double, Double)]) -> Double {
        guard let first = points.first, let last = points.last
        else { return 0 }
        if p <= first.0 { return first.1 }
        if p >= last.0 { return last.1 }
        for i in 1..<points.count where p <= points[i].0 {
            let a = points[i - 1]
            let b = points[i]
            let span = b.0 - a.0
            if span <= 0 { return b.1 }
            return a.1 + (b.1 - a.1) * (p - a.0) / span
        }
        return last.1
    }

    /// Ember fade: in by 15%, then out to the end.
    private func emberAlpha(_ p: Double) -> Double {
        keyValue(p, [(0, 0), (0.15, 0.95), (1, 0)])
    }

    // MARK: Drawing primitives

    private mutating func glowDot(center: CGPoint,
                                  radius: Double,
                                  color: Color,
                                  alpha: Double) {
        let a = alpha * alphaScale
        guard a > 0.003, radius > 0 else { return }
        let glowRadius = radius * 3.2
        let glowRect = CGRect(x: center.x - glowRadius,
                              y: center.y - glowRadius,
                              width: glowRadius * 2,
                              height: glowRadius * 2)
        context.fill(
            Path(ellipseIn: glowRect),
            with: .radialGradient(
                Gradient(colors: [color.opacity(a * 0.38),
                                  color.opacity(0)]),
                center: center,
                startRadius: 0,
                endRadius: glowRadius))
        let coreRect = CGRect(x: center.x - radius,
                              y: center.y - radius,
                              width: radius * 2,
                              height: radius * 2)
        context.fill(Path(ellipseIn: coreRect),
                     with: .color(color.opacity(a)))
    }

    /// Soft elliptical cloud / mist / glow blob.
    private mutating func blob(center: CGPoint,
                               width: Double,
                               height: Double,
                               color: Color,
                               alpha: Double) {
        let a = alpha * alphaScale
        guard a > 0.003, width > 0, height > 0 else { return }
        let rect = CGRect(x: center.x - width / 2,
                          y: center.y - height / 2,
                          width: width, height: height)
        context.fill(
            Path(ellipseIn: rect),
            with: .radialGradient(
                Gradient(stops: [
                    .init(color: color.opacity(a), location: 0),
                    .init(color: color.opacity(a * 0.45),
                          location: 0.55),
                    .init(color: color.opacity(0), location: 1),
                ]),
                center: center,
                startRadius: 0,
                endRadius: max(width, height) / 2))
    }

    private mutating func line(from: CGPoint,
                               to: CGPoint,
                               width: Double,
                               shading: GraphicsContext.Shading) {
        var path = Path()
        path.move(to: from)
        path.addLine(to: to)
        context.stroke(path, with: shading,
                       style: StrokeStyle(lineWidth: width,
                                          lineCap: .round))
    }

    /// Four-point sparkle cross (ice flares, bloom
    /// twinkles), rotating as it brightens.
    private mutating func sparkle(center: CGPoint,
                                  size s: Double,
                                  strength: Double,
                                  color: Color) {
        let a = strength * alphaScale
        guard a > 0.01 else { return }
        let half = s * (0.2 + 0.8 * strength) / 2
        let angle = Double.pi / 4 * strength
        for k in 0..<2 {
            let t = angle + Double(k) * Double.pi / 2
            let dx = cos(t) * half
            let dy = sin(t) * half
            line(from: CGPoint(x: center.x - dx,
                               y: center.y - dy),
                 to: CGPoint(x: center.x + dx,
                             y: center.y + dy),
                 width: 3.2,
                 shading: .color(color.opacity(a * 0.30)))
            line(from: CGPoint(x: center.x - dx,
                               y: center.y - dy),
                 to: CGPoint(x: center.x + dx,
                             y: center.y + dy),
                 width: 1.6,
                 shading: .color(color.opacity(a)))
        }
    }

    /// Diagonal light-sweep band (ice / bloom / monolith
    /// shine), gradient across its width.
    private mutating func sweepBand(centerX: Double,
                                    top: Double,
                                    width: Double,
                                    height: Double,
                                    skew: Double,
                                    color: Color,
                                    alpha: Double) {
        let a = alpha * alphaScale
        guard a > 0.003 else { return }
        var path = Path()
        path.move(to: CGPoint(x: centerX - width / 2 + skew,
                              y: top))
        path.addLine(to: CGPoint(x: centerX + width / 2 + skew,
                                 y: top))
        path.addLine(to: CGPoint(x: centerX + width / 2 - skew,
                                 y: top + height))
        path.addLine(to: CGPoint(x: centerX - width / 2 - skew,
                                 y: top + height))
        path.closeSubpath()
        context.fill(
            path,
            with: .linearGradient(
                Gradient(colors: [color.opacity(0),
                                  color.opacity(a),
                                  color.opacity(0)]),
                startPoint: CGPoint(x: centerX - width / 2,
                                    y: top),
                endPoint: CGPoint(x: centerX + width / 2,
                                  y: top)))
    }

    // MARK: Shared layers

    /// The two drifting mist layers every Python theme has
    /// (26s / 34s alternate, blurred pale ellipses).
    private mutating func drawMist() {
        let mist = Color(red: 221 / 255, green: 230 / 255,
                         blue: 242 / 255)
        let layers: [(top: Double, duration: Double,
                      phase: Double, alpha: Double)] = [
            (0.06, 26, 0, 0.15),
            (0.54, 34, 12.0 / 34.0, 0.11),
        ]
        for layer in layers {
            let p = pulse(layer.duration * 2, layer.phase / 2)
            let width = w * 1.6 * (1 + 0.12 * p)
            let centerX = w * (0.39 + 0.25 * p)
            let centerY = h * (layer.top + 0.22)
            blob(center: CGPoint(x: centerX, y: centerY),
                 width: width, height: h * 0.44,
                 color: mist, alpha: layer.alpha)
        }
    }

    /// Rising embers / spores / ash / motes: the Python
    /// `ember` keyframes with per-effect parameters.
    private mutating func drawRising(seed: UInt64,
                                     count: Int,
                                     sizeLo: Double,
                                     sizeHi: Double,
                                     durLo: Double,
                                     durHi: Double,
                                     dxLo: Double,
                                     dxHi: Double,
                                     color: Color) {
        var rng = SeededRandom(seed: seed)
        for _ in 0..<count {
            let x0 = rng.range(0, 1) * w
            let s = rng.range(sizeLo, sizeHi)
            let d = rng.range(durLo, durHi)
            let phase = rng.next()
            let dx = rng.range(dxLo, dxHi)
            let p = cycle(d, phase)
            let y = (h + 12) - p * (h * 1.08 + 24)
            glowDot(center: CGPoint(x: x0 + dx * p, y: y),
                    radius: s / 2, color: color,
                    alpha: emberAlpha(p))
        }
    }

    /// Twinkling stars in a band of the screen.
    private mutating func drawStars(seed: UInt64,
                                    count: Int,
                                    yLo: Double,
                                    yHi: Double) {
        var rng = SeededRandom(seed: seed)
        for _ in 0..<count {
            let x = rng.range(0, 1) * w
            let y = rng.range(yLo, yHi) * h
            let s = rng.range(1, 2.6)
            let d = rng.range(2.4, 6)
            let phase = rng.next()
            let tw = pulse(d, phase)
            glowDot(center: CGPoint(x: x, y: y),
                    radius: s / 2, color: whiteish,
                    alpha: 0.10 + 0.90 * tw)
        }
    }

    /// Drifting fog / cloud ellipses (clouds, tide,
    /// aurora ground mist), optionally reversed.
    private mutating func drawDrift(seed: UInt64,
                                    count: Int,
                                    yLo: Double,
                                    yHi: Double,
                                    widthLo: Double,
                                    widthHi: Double,
                                    heightRatio: Double,
                                    alphaLo: Double,
                                    alphaHi: Double,
                                    durLo: Double,
                                    durHi: Double,
                                    color: Color,
                                    reversed: Bool) {
        var rng = SeededRandom(seed: seed)
        for _ in 0..<count {
            let y = rng.range(yLo, yHi) * h
            let width = rng.range(widthLo, widthHi)
            let alpha = rng.range(alphaLo, alphaHi)
            let d = rng.range(durLo, durHi)
            let phase = rng.next()
            var p = cycle(d, phase)
            if reversed { p = 1 - p }
            let centerX = -440 + width / 2 + p * (w + 900)
            blob(center: CGPoint(x: centerX, y: y),
                 width: width, height: width * heightRatio,
                 color: color, alpha: alpha)
        }
    }

    // MARK: Per-theme effects

    mutating func draw() {
        drawMist()
        switch palette.id {
        case "portal": drawPortal()
        case "storm": drawStorm()
        case "saturn", "nebula": drawDust()
        case "horizon": drawHorizon()
        case "glacier": drawGlacier()
        case "monolith": drawMonolith()
        case "bloom": drawBloom()
        case "twinmoons": drawTwinMoons()
        case "verdant": drawVerdant()
        default: drawDust()
        }
    }

    /// Saturn / Nebula: 16 glowing dust embers rising.
    private mutating func drawDust() {
        drawRising(seed: 101, count: 16,
                   sizeLo: 2, sizeHi: 5.5,
                   durLo: 9, durHi: 20,
                   dxLo: -40, dxHi: 40, color: ember)
    }

    /// Portal: 30 twinkling stars + a shooting star
    /// every 8 seconds.
    private mutating func drawPortal() {
        drawStars(seed: 202, count: 30, yLo: 0, yHi: 0.70)
        let p = cycle(8, 0)
        if p < 0.14 {
            let q = p / 0.14
            let alpha = keyValue(q, [(0, 0), (0.3, 1), (1, 0)])
                * alphaScale
            let head = CGPoint(x: w * 0.72 - 250 * q,
                               y: h * 0.08 + 180 * q)
            let tail = CGPoint(x: head.x + 104, y: head.y - 74)
            line(from: tail, to: head, width: 2,
                 shading: .linearGradient(
                     Gradient(colors: [whiteish.opacity(0),
                                       whiteish.opacity(alpha)]),
                     startPoint: tail, endPoint: head))
            glowDot(center: head, radius: 1.6,
                    color: whiteish, alpha: alpha)
        }
    }

    /// Storm: 22 slanted rain streaks + a lightning
    /// flash every 8 seconds.
    private mutating func drawStorm() {
        var rng = SeededRandom(seed: 303)
        for _ in 0..<22 {
            let x = rng.range(0, 1.1) * w
            let len = rng.range(26, 60)
            let d = rng.range(0.8, 1.6)
            let phase = rng.next()
            let p = cycle(d, phase)
            let topY = -90 + p * h * 1.18
            let slant = len * 0.21
            let top = CGPoint(x: x + slant / 2, y: topY)
            let bottom = CGPoint(x: x - slant / 2,
                                 y: topY + len)
            line(from: top, to: bottom, width: 1.5,
                 shading: .linearGradient(
                     Gradient(colors: [gold.opacity(0),
                                       gold.opacity(0.60
                                                    * alphaScale)]),
                     startPoint: top, endPoint: bottom))
        }
        let p = cycle(8, 0)
        let flash = keyValue(p, [(0.90, 0), (0.91, 0.95),
                                 (0.92, 0.10), (0.935, 0.75),
                                 (0.96, 0), (1, 0)])
        if flash > 0.01 {
            let color = Color(red: 190 / 255, green: 215 / 255,
                              blue: 255 / 255)
            context.fill(Path(CGRect(x: 0, y: 0,
                                     width: size.width,
                                     height: size.height)),
                         with: .color(color.opacity(
                             0.26 * flash * alphaScale)))
        }
    }

    /// Horizon: drifting clouds high and low, sun rays,
    /// water glints, far cloud lightning, rising motes.
    private mutating func drawHorizon() {
        // Far cloud lightning glows.
        let glows: [(x: Double, y: Double, width: Double,
                     height: Double, duration: Double,
                     phase: Double)] = [
            (0.78, 0.245, 0.56, 0.17, 9, 0),
            (0.26, 0.30, 0.40, 0.12, 13, 5.0 / 13.0),
        ]
        for glow in glows {
            let p = cycle(glow.duration, glow.phase)
            let flash = keyValue(p, [(0.86, 0), (0.87, 0.90),
                                     (0.88, 0.15), (0.895, 0.70),
                                     (0.92, 0), (1, 0)])
            if flash > 0.01 {
                blob(center: CGPoint(x: glow.x * w,
                                     y: glow.y * h),
                     width: glow.width * w,
                     height: glow.height * h,
                     color: Color(red: 205 / 255,
                                  green: 224 / 255,
                                  blue: 1),
                     alpha: 0.85 * flash)
            }
        }
        // Sun rays: tall soft gold ellipses, tilted.
        var rng = SeededRandom(seed: 404)
        for _ in 0..<2 {
            let x = rng.range(-0.08, 0.70) * w
            let width = rng.range(70, 130)
            let tilt = rng.range(-28, -12) * Double.pi / 180
            let d = rng.range(9, 16)
            let phase = rng.next()
            let strength = pulse(d, phase) * 0.90
            let saved = context.transform
            context.translateBy(x: CGFloat(x + width / 2),
                                y: CGFloat(-0.06 * h))
            context.rotate(by: Angle(radians: tilt))
            blob(center: CGPoint(x: 0, y: h * 0.39),
                 width: width, height: h * 0.78,
                 color: gold, alpha: 0.26 * strength)
            context.transform = saved
        }
        let cloud = Color(red: 236 / 255, green: 244 / 255,
                          blue: 1)
        drawDrift(seed: 405, count: 3,
                  yLo: 0.06, yHi: 0.30,
                  widthLo: 190, widthHi: 330,
                  heightRatio: 0.30,
                  alphaLo: 0.10, alphaHi: 0.22,
                  durLo: 70, durHi: 120,
                  color: cloud, reversed: false)
        drawDrift(seed: 406, count: 3,
                  yLo: 0.66, yHi: 0.92,
                  widthLo: 260, widthHi: 420,
                  heightRatio: 0.30,
                  alphaLo: 0.16, alphaHi: 0.30,
                  durLo: 90, durHi: 150,
                  color: cloud, reversed: true)
        // Water glints.
        var glints = SeededRandom(seed: 407)
        for _ in 0..<12 {
            let x = glints.range(0.22, 0.92) * w
            let y = glints.range(0.40, 0.52) * h
            let s = glints.range(2, 4.2)
            let d = glints.range(2.2, 5)
            let phase = glints.next()
            let tw = pulse(d, phase)
            glowDot(center: CGPoint(x: x, y: y),
                    radius: s * (0.3 + 0.95 * tw) / 2,
                    color: whiteish, alpha: tw)
        }
        drawRising(seed: 408, count: 8,
                   sizeLo: 1.5, sizeHi: 3.2,
                   durLo: 14, durHi: 26,
                   dxLo: -30, dxHi: 60,
                   color: Color(red: 1, green: 233 / 255,
                                blue: 210 / 255))
    }

    /// Glacier: snowfall, ice sparkles, wind streaks
    /// and a slow light sweep.
    private mutating func drawGlacier() {
        let p = cycle(12, 0)
        if p > 0.4 {
            let q = (p - 0.4) / 0.6
            sweepBand(centerX: w * (-0.26 + 1.80 * q),
                      top: h * 0.48, width: w * 0.38,
                      height: h * 0.52, skew: h * 0.08,
                      color: Color(red: 190 / 255,
                                   green: 230 / 255, blue: 1),
                      alpha: 0.20)
        }
        var rng = SeededRandom(seed: 505)
        for _ in 0..<22 {
            let x0 = rng.range(0, 1) * w
            let s = rng.range(2, 5.2)
            let d = rng.range(7, 15)
            let phase = rng.next()
            let dx = rng.range(-70, 70)
            let q = cycle(d, phase)
            let y = -12 + q * h * 1.08
            let alpha = keyValue(q, [(0, 0), (0.10, 0.95),
                                     (1, 0.25)])
            glowDot(center: CGPoint(x: x0 + dx * q, y: y),
                    radius: s / 2, color: whiteish,
                    alpha: alpha)
        }
        var sparks = SeededRandom(seed: 506)
        for _ in 0..<7 {
            let x = sparks.range(0.06, 0.94) * w
            let y = sparks.range(0.52, 0.92) * h
            let s = sparks.range(11, 24)
            let d = sparks.range(3, 6.5)
            let phase = sparks.next()
            sparkle(center: CGPoint(x: x, y: y), size: s,
                    strength: pulse(d, phase),
                    color: whiteish)
        }
        var wind = SeededRandom(seed: 507)
        for _ in 0..<4 {
            let y = wind.range(0.08, 0.46) * h
            let width = wind.range(90, 190)
            let d = wind.range(4, 8)
            let phase = wind.next()
            let q = cycle(d, phase)
            let centerX = -200 + q * (w + 400)
            let alpha = sin(Double.pi * q) * 0.80 * alphaScale
            let from = CGPoint(x: centerX - width / 2, y: y)
            let to = CGPoint(x: centerX + width / 2, y: y)
            line(from: from, to: to, width: 1.3,
                 shading: .linearGradient(
                     Gradient(colors: [whiteish.opacity(0),
                                       whiteish.opacity(alpha),
                                       whiteish.opacity(0)]),
                     startPoint: from, endPoint: to))
        }
    }

    /// Monolith: water ripples, sea fog, spray, glass
    /// shine and a breathing wave glow.
    private mutating func drawMonolith() {
        let glowPulse = pulse(12, 0)
        blob(center: CGPoint(x: w * 0.41, y: h * 0.43),
             width: w * 0.28 * (0.9 + 0.22 * glowPulse),
             height: h * 0.26 * (0.9 + 0.22 * glowPulse),
             color: Color(red: 140 / 255, green: 195 / 255,
                          blue: 240 / 255),
             alpha: 0.38 * (0.25 + 0.60 * glowPulse))
        let shine = cycle(8, 0)
        if shine > 0.35 {
            let q = (shine - 0.35) / 0.65
            sweepBand(centerX: w * (0.62 - 0.42 * q),
                      top: h * 0.09, width: w * 0.10,
                      height: h * 0.58, skew: h * 0.05,
                      color: whiteish, alpha: 0.34)
        }
        var rng = SeededRandom(seed: 606)
        var ripples: [(x: Double, y: Double, width: Double,
                       duration: Double, phase: Double)] = []
        for _ in 0..<4 {
            ripples.append((rng.range(0.22, 0.86),
                            rng.range(0.64, 0.86),
                            rng.range(110, 230),
                            rng.range(5, 9),
                            rng.next()))
        }
        ripples.append((0.40, 0.68, 190, 6, 1.0 / 6.0))
        ripples.append((0.72, 0.67, 120, 7, 3.0 / 7.0))
        let rippleColor = Color(red: 215 / 255,
                                green: 232 / 255,
                                blue: 247 / 255)
        for ripple in ripples {
            let p = cycle(ripple.duration, ripple.phase)
            let eased = 1 - (1 - p) * (1 - p)
            let width = ripple.width * (0.05 + 0.95 * eased)
            let height = ripple.width * (0.012 + 0.248 * eased)
            let alpha = keyValue(p, [(0, 0), (0.15, 0.75),
                                     (1, 0)])
                * 0.60 * alphaScale
            guard alpha > 0.005 else { continue }
            let rect = CGRect(x: ripple.x * w - width / 2,
                              y: ripple.y * h - height / 2,
                              width: width, height: height)
            context.stroke(Path(ellipseIn: rect),
                           with: .color(
                               rippleColor.opacity(alpha)),
                           style: StrokeStyle(lineWidth: 1.3))
        }
        drawDrift(seed: 607, count: 3,
                  yLo: 0.52, yHi: 0.76,
                  widthLo: 300, widthHi: 480,
                  heightRatio: 0.20,
                  alphaLo: 0.14, alphaHi: 0.26,
                  durLo: 80, durHi: 140,
                  color: Color(red: 214 / 255, green: 228 / 255,
                               blue: 242 / 255),
                  reversed: false)
        var spray = SeededRandom(seed: 608)
        for _ in 0..<9 {
            let x0 = spray.range(0.31, 0.50) * w
            let y0 = spray.range(0.62, 0.68) * h
            let s = spray.range(1.6, 3.6)
            let d = spray.range(2.6, 5)
            let phase = spray.next()
            let dx = spray.range(-40, 40)
            let dy = -spray.range(50, 130)
            let p = cycle(d, phase)
            let eased = 1 - pow(1 - p, 3)
            let alpha = keyValue(p, [(0, 0), (0.12, 0.95),
                                     (1, 0)])
            glowDot(center: CGPoint(x: x0 + dx * eased,
                                    y: y0 + dy * eased),
                    radius: s / 2,
                    color: Color(red: 233 / 255,
                                 green: 243 / 255,
                                 blue: 251 / 255),
                    alpha: alpha)
        }
    }

    /// Bloom: rising bokeh orbs, fireflies, coloured
    /// twinkles and a soft light sweep.
    private mutating func drawBloom() {
        let p = cycle(15, 0)
        if p > 0.4 {
            let q = (p - 0.4) / 0.6
            sweepBand(centerX: w * (-0.30 + 1.85 * q),
                      top: 0, width: w * 0.40, height: h,
                      skew: h * 0.10,
                      color: Color(red: 210 / 255,
                                   green: 180 / 255, blue: 1),
                      alpha: 0.16)
        }
        let orbColors = [
            Color(red: 120 / 255, green: 225 / 255,
                  blue: 235 / 255),
            Color(red: 200 / 255, green: 160 / 255,
                  blue: 245 / 255),
            Color(red: 1, green: 205 / 255, blue: 140 / 255),
        ]
        var rng = SeededRandom(seed: 707)
        for _ in 0..<12 {
            let x0 = rng.range(0, 0.96) * w
            let s = rng.range(16, 62)
            let colorIndex = min(2, Int(rng.next() * 3))
            let d = rng.range(11, 22)
            let phase = rng.next()
            let dx = rng.range(-50, 50)
            let q = cycle(d, phase)
            let scale = 0.6 + 0.55 * q
            let radius = s * scale / 2
            let center = CGPoint(
                x: x0 + dx * q,
                y: (h + 70) - q * h * 1.05)
            let alpha = keyValue(q, [(0, 0), (0.15, 0.85),
                                     (0.85, 0.55), (1, 0)])
                * alphaScale
            guard alpha > 0.005 else { continue }
            let rect = CGRect(x: center.x - radius,
                              y: center.y - radius,
                              width: radius * 2,
                              height: radius * 2)
            let color = orbColors[colorIndex]
            context.fill(
                Path(ellipseIn: rect),
                with: .radialGradient(
                    Gradient(stops: [
                        .init(color: Color.white
                                  .opacity(alpha * 0.50),
                              location: 0),
                        .init(color: color.opacity(alpha * 0.34),
                              location: 0.52),
                        .init(color: color.opacity(0),
                              location: 1),
                    ]),
                    center: CGPoint(x: center.x - radius * 0.3,
                                    y: center.y - radius * 0.4),
                    startRadius: 0,
                    endRadius: radius * 1.45))
            context.stroke(
                Path(ellipseIn: rect),
                with: .color(Color.white.opacity(alpha * 0.16)),
                style: StrokeStyle(lineWidth: 1))
        }
        var flies = SeededRandom(seed: 708)
        for _ in 0..<14 {
            let x0 = flies.range(0.04, 0.92) * w
            let y0 = flies.range(0.08, 0.78) * h
            let d = flies.range(7, 14)
            let phase = flies.next()
            let dx = flies.range(-60, 60)
            let dy = flies.range(-70, 40)
            let q = cycle(d, phase)
            let xOff = keyValue(q, [(0, 0), (0.5, dx),
                                    (1, -0.4 * dx)])
            let yOff = keyValue(q, [(0, 0), (0.5, dy),
                                    (1, -1.2 * dy)])
            let alpha = keyValue(q, [(0, 0), (0.2, 1),
                                     (0.5, 0.3), (0.8, 1),
                                     (1, 0)])
            glowDot(center: CGPoint(x: x0 + xOff,
                                    y: y0 + yOff),
                    radius: 1.5,
                    color: Color(red: 1, green: 230 / 255,
                                 blue: 176 / 255),
                    alpha: alpha)
        }
        var twinkles = SeededRandom(seed: 709)
        for _ in 0..<9 {
            let x = twinkles.range(0.02, 0.90) * w
            let y = twinkles.range(0.08, 0.72) * h
            let s = twinkles.range(9, 20)
            let d = twinkles.range(2.6, 6)
            let phase = twinkles.next()
            sparkle(center: CGPoint(x: x, y: y), size: s,
                    strength: pulse(d, phase),
                    color: Color(red: 233 / 255, green: 251 / 255,
                                 blue: 1))
        }
    }

    /// Twin Moons: twinkling stars, moon halo, low pink
    /// haze and drifting spores.
    private mutating func drawTwinMoons() {
        let haloPulse = pulse(14, 0)
        blob(center: CGPoint(x: w * 0.37, y: h * 0.40),
             width: w * 0.58 * (0.9 + 0.22 * haloPulse),
             height: h * 0.36 * (0.9 + 0.22 * haloPulse),
             color: Color(red: 1, green: 196 / 255,
                          blue: 186 / 255),
             alpha: 0.42 * (0.25 + 0.60 * haloPulse))
        let hazeShift = -0.06 + 0.12 * pulse(52, 0)
        let hazeColor = Color(red: 1, green: 120 / 255,
                              blue: 150 / 255)
        let hazeRect = CGRect(x: w * (-0.5 + hazeShift),
                              y: h * 0.56,
                              width: w * 2, height: h * 0.15)
        context.fill(
            Path(hazeRect),
            with: .linearGradient(
                Gradient(colors: [
                    hazeColor.opacity(0),
                    hazeColor.opacity(0.14 * alphaScale),
                    hazeColor.opacity(0),
                ]),
                startPoint: CGPoint(x: 0, y: h * 0.56),
                endPoint: CGPoint(x: 0, y: h * 0.71)))
        drawStars(seed: 808, count: 26, yLo: 0.01, yHi: 0.38)
        drawRising(seed: 809, count: 10,
                   sizeLo: 2, sizeHi: 4.5,
                   durLo: 12, durHi: 24,
                   dxLo: -40, dxHi: 60,
                   color: Color(red: 1, green: 194 / 255,
                                blue: 208 / 255))
    }

    /// Verdant: aurora ribbons, planet rim glow, ground
    /// mist and floating ash.
    private mutating func drawVerdant() {
        let rimPulse = pulse(12, 0)
        blob(center: CGPoint(x: w * 0.59, y: h * 0.36),
             width: w * 0.50 * (0.9 + 0.22 * rimPulse),
             height: h * 0.32 * (0.9 + 0.22 * rimPulse),
             color: Color(red: 120 / 255, green: 1,
                          blue: 190 / 255),
             alpha: 0.36 * (0.25 + 0.60 * rimPulse))
        let bandColors = [
            Color(red: 60 / 255, green: 1, blue: 170 / 255),
            Color(red: 90 / 255, green: 230 / 255, blue: 1),
            Color(red: 150 / 255, green: 1, blue: 120 / 255),
        ]
        var rng = SeededRandom(seed: 909)
        for _ in 0..<3 {
            let y = rng.range(0.02, 0.20) * h
            let height = rng.range(90, 160)
            let skew = rng.range(-9, 9)
            let colorIndex = min(2, Int(rng.next() * 3))
            let d = rng.range(9, 17)
            let phase = rng.next()
            let p = pulse(d * 2, phase / 2)
            let alpha = 0.15 + 0.70 * p
            let centerX = w * (0.46 + 0.09 * p)
            let centerY = y + height / 2
            let tilt = skew * (1 - 1.6 * p)
                * Double.pi / 180
            let saved = context.transform
            context.translateBy(x: CGFloat(centerX),
                                y: CGFloat(centerY))
            context.rotate(by: Angle(radians: tilt))
            blob(center: .zero, width: w * 1.4,
                 height: height * (0.8 + 0.35 * p),
                 color: bandColors[colorIndex],
                 alpha: 0.40 * alpha)
            context.transform = saved
        }
        drawDrift(seed: 910, count: 3,
                  yLo: 0.68, yHi: 0.90,
                  widthLo: 300, widthHi: 480,
                  heightRatio: 0.20,
                  alphaLo: 0.14, alphaHi: 0.26,
                  durLo: 90, durHi: 150,
                  color: Color(red: 175 / 255, green: 238 / 255,
                               blue: 214 / 255),
                  reversed: false)
        drawRising(seed: 911, count: 12,
                   sizeLo: 1.8, sizeHi: 4,
                   durLo: 13, durHi: 26,
                   dxLo: -40, dxHi: 60,
                   color: Color(red: 181 / 255, green: 1,
                                blue: 224 / 255))
    }
}
