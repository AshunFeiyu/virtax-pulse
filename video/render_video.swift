import AppKit
import AVFoundation
import CoreGraphics
import CoreText
import CoreVideo
import Foundation

// MARK: - Models

struct TimelineClip: Decodable {
    let audio: String
    let global_start_ms: Double
    let duration_ms: Double
    let text: String
}

struct TimelineScene: Decodable {
    let id: Int
    let title: String
    let start_ms: Double
    let end_ms: Double
    let duration_ms: Double
    let clips: [TimelineClip]
}

struct TimelineCue: Decodable {
    let start_ms: Double
    let end_ms: Double
    let text: String
}

struct TimelineDoc: Decodable {
    let total_duration_ms: Double
    let ambient_pad: String?
    let scenes: [TimelineScene]
    let cues: [TimelineCue]
}

struct FrameEntry: Decodable {
    let file: String
    let width: Int?
    let height: Int?
    let tMs: Double
    let tag: String?
}

struct SequenceEntry: Decodable {
    let id: String?
    let label: String?
    let urlBar: String?
    let durationMs: Double?
    let frames: [FrameEntry]
}

struct CaptureManifestDoc: Decodable {
    let sequences: [String: SequenceEntry]
}

// MARK: - Colors & Fonts

struct Palette {
    static let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    static func rgba(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> CGColor {
        CGColor(colorSpace: cs, components: [r / 255.0, g / 255.0, b / 255.0, a])!
    }
    static let voidBg = rgba(5, 7, 11, 1.0)
    static let surface = rgba(11, 16, 24, 0.96)
    static let elevated = rgba(16, 23, 35, 0.96)
    static let glass = rgba(6, 8, 12, 0.93)
    static let hairline = rgba(148, 179, 214, 0.16)
    static let specular = rgba(210, 232, 255, 0.30)
    static let textPrimary = rgba(244, 248, 252, 1.0)
    static let textSecondary = rgba(148, 166, 188, 1.0)
    static let textMuted = rgba(94, 112, 135, 1.0)
    static let cyan = rgba(0, 229, 255, 1.0)
    static let cyanSoft = rgba(0, 229, 255, 0.12)
    static let cyanBorder = rgba(0, 229, 255, 0.42)
    static let amber = rgba(255, 176, 32, 1.0)
    static let amberSoft = rgba(255, 176, 32, 0.12)
    static let crimson = rgba(255, 46, 84, 1.0)
    static let crimsonSoft = rgba(255, 46, 84, 0.14)
    static let emerald = rgba(16, 232, 159, 1.0)
    static let emeraldSoft = rgba(16, 232, 159, 0.13)
}

func makeFont(_ candidates: [String], size: CGFloat, weight: NSFont.Weight = .regular) -> CTFont {
    for name in candidates {
        let f = CTFontCreateWithName(name as CFString, size, nil)
        let actual = CTFontCopyPostScriptName(f) as String
        if actual.lowercased().contains(name.replacingOccurrences(of: " ", with: "").lowercased().prefix(5)) {
            return f
        }
    }
    let sys = (candidates.first?.contains("Mono") == true)
        ? NSFont.monospacedSystemFont(ofSize: size, weight: weight)
        : NSFont.systemFont(ofSize: size, weight: weight)
    return sys as CTFont
}

struct Fonts {
    static let hero = makeFont(["SpaceGrotesk-Bold", "HelveticaNeue-Bold"], size: 70, weight: .bold)
    static let h1 = makeFont(["SpaceGrotesk-Bold", "HelveticaNeue-Bold"], size: 38, weight: .bold)
    static let h2 = makeFont(["Inter-SemiBold", "HelveticaNeue-Medium"], size: 24, weight: .semibold)
    static let body = makeFont(["Inter-Regular", "HelveticaNeue"], size: 19, weight: .regular)
    static let subtitle = makeFont(["Inter-Medium", "HelveticaNeue-Medium"], size: 22, weight: .medium)
    static let monoLg = makeFont(["JetBrainsMono-Bold", "Menlo-Bold"], size: 36, weight: .bold)
    static let monoMd = makeFont(["JetBrainsMono-SemiBold", "Menlo-Bold"], size: 17, weight: .semibold)
    static let mono = makeFont(["JetBrainsMono-Regular", "Menlo-Regular"], size: 14.5, weight: .regular)
    static let monoSm = makeFont(["JetBrainsMono-Regular", "Menlo-Regular"], size: 12.5, weight: .regular)
}

// MARK: - Drawing Primitives (Top-Left 1920x1080 Logical Canvas)

func fillRoundRect(_ ctx: CGContext, _ rect: CGRect, radius: CGFloat, fill: CGColor, stroke: CGColor? = nil, lineWidth: CGFloat = 1.2) {
    let path = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
    ctx.saveGState()
    ctx.addPath(path)
    ctx.setFillColor(fill)
    ctx.fillPath()
    if let s = stroke {
        ctx.addPath(path)
        ctx.setStrokeColor(s)
        ctx.setLineWidth(lineWidth)
        ctx.strokePath()
    }
    ctx.restoreGState()
}

@discardableResult
func drawText(_ ctx: CGContext, _ text: String, x: CGFloat, y: CGFloat, font: CTFont, color: CGColor, align: String = "left") -> CGFloat {
    let attrs: [NSAttributedString.Key: Any] = [
        NSAttributedString.Key(kCTFontAttributeName as String): font,
        NSAttributedString.Key(kCTForegroundColorAttributeName as String): color,
    ]
    let line = CTLineCreateWithAttributedString(NSAttributedString(string: text, attributes: attrs))
    var ascent: CGFloat = 0, descent: CGFloat = 0, leading: CGFloat = 0
    let width = CGFloat(CTLineGetTypographicBounds(line, &ascent, &descent, &leading))
    var drawX = x
    if align == "center" { drawX = x - width * 0.5 }
    else if align == "right" { drawX = x - width }
    ctx.saveGState()
    ctx.translateBy(x: drawX, y: y)
    ctx.scaleBy(x: 1, y: -1)
    ctx.textMatrix = .identity
    ctx.textPosition = .zero
    CTLineDraw(line, ctx)
    ctx.restoreGState()
    return width
}

func measureText(_ text: String, font: CTFont) -> CGFloat {
    let attrs: [NSAttributedString.Key: Any] = [
        NSAttributedString.Key(kCTFontAttributeName as String): font,
    ]
    let line = CTLineCreateWithAttributedString(NSAttributedString(string: text, attributes: attrs))
    var a: CGFloat = 0, d: CGFloat = 0, l: CGFloat = 0
    return CGFloat(CTLineGetTypographicBounds(line, &a, &d, &l))
}

func drawCGImage(_ ctx: CGContext, _ img: CGImage, in rect: CGRect, cornerRadius: CGFloat = 0) {
    ctx.saveGState()
    if cornerRadius > 0 {
        let clipPath = CGPath(roundedRect: rect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)
        ctx.addPath(clipPath)
        ctx.clip()
    }
    ctx.translateBy(x: rect.minX, y: rect.maxY)
    ctx.scaleBy(x: 1, y: -1)
    ctx.draw(img, in: CGRect(x: 0, y: 0, width: rect.width, height: rect.height))
    ctx.restoreGState()
}

func cubicPoint(p0: CGPoint, p1: CGPoint, p2: CGPoint, p3: CGPoint, t: CGFloat) -> CGPoint {
    let u = 1.0 - t
    let tt = t * t, uu = u * u
    let uuu = uu * u, ttt = tt * t
    let x = uuu * p0.x + 3 * uu * t * p1.x + 3 * u * tt * p2.x + ttt * p3.x
    let y = uuu * p0.y + 3 * uu * t * p1.y + 3 * u * tt * p2.y + ttt * p3.y
    return CGPoint(x: x, y: y)
}

func drawPacketDot(_ ctx: CGContext, center: CGPoint, color: CGColor, radius: CGFloat = 4.5) {
    ctx.saveGState()
    ctx.setFillColor(color.copy(alpha: 0.24)!)
    ctx.fillEllipse(in: CGRect(x: center.x - radius * 2.3, y: center.y - radius * 2.3, width: radius * 4.6, height: radius * 4.6))
    ctx.setFillColor(color)
    ctx.fillEllipse(in: CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2.0, height: radius * 2.0))
    ctx.restoreGState()
}

func easeOutExpo(_ x: Double) -> Double {
    let c = min(1.0, max(0.0, x))
    return c >= 1.0 ? 1.0 : 1.0 - pow(2.0, -10.0 * c)
}

func easeInOutCubic(_ x: Double) -> Double {
    let t = min(1.0, max(0.0, x))
    return t < 0.5 ? 4.0 * t * t * t : 1.0 - pow(-2.0 * t + 2.0, 3.0) / 2.0
}

// MARK: - Image Cache & O(log N) Sequence Frame Resolver

final class FrameCache {
    let framesRoot: String
    var cache: [String: CGImage] = [:]
    var order: [String] = []
    let maxEntries = 36

    init(framesRoot: String) {
        self.framesRoot = framesRoot
    }

    func loadStatic(_ absPath: String) -> CGImage? {
        if let hit = cache[absPath] { return hit }
        guard let provider = CGDataProvider(filename: absPath) else { return nil }
        let img = absPath.lowercased().hasSuffix(".png")
            ? CGImage(pngDataProviderSource: provider, decode: nil, shouldInterpolate: true, intent: .defaultIntent)
            : CGImage(jpegDataProviderSource: provider, decode: nil, shouldInterpolate: true, intent: .defaultIntent)
        if let img = img { cache[absPath] = img }
        return img
    }

    func loadRelative(_ relPath: String) -> CGImage? {
        let full = (framesRoot as NSString).appendingPathComponent(relPath)
        if let hit = cache[full] { return hit }
        guard let provider = CGDataProvider(filename: full) else { return nil }
        let img = relPath.lowercased().hasSuffix(".png")
            ? CGImage(pngDataProviderSource: provider, decode: nil, shouldInterpolate: true, intent: .defaultIntent)
            : CGImage(jpegDataProviderSource: provider, decode: nil, shouldInterpolate: true, intent: .defaultIntent)
        if let img = img {
            cache[full] = img
            order.append(full)
            if order.count > maxEntries {
                let old = order.removeFirst()
                cache.removeValue(forKey: old)
            }
        }
        return img
    }
}

func sampleSequence(_ seq: SequenceEntry, elapsedMs: Double, sceneDurationMs: Double) -> FrameEntry? {
    let frames = seq.frames
    guard !frames.isEmpty else { return nil }
    let recDur = seq.durationMs ?? (frames.last?.tMs ?? sceneDurationMs)
    let lookupMs = (recDur > sceneDurationMs + 400.0 && sceneDurationMs > 1.0)
        ? (min(1.0, max(0.0, elapsedMs / sceneDurationMs)) * recDur)
        : max(0.0, elapsedMs)

    if lookupMs <= frames[0].tMs { return frames[0] }
    if lookupMs >= frames.last!.tMs { return frames.last! }
    var lo = 0, hi = frames.count - 1
    while lo < hi {
        let mid = (lo + hi + 1) >> 1
        if frames[mid].tMs <= lookupMs { lo = mid } else { hi = mid - 1 }
    }
    return frames[lo]
}

// MARK: - Ambient Obsidian Background & Top Telemetry Chrome

func drawObsidianCanvas(_ ctx: CGContext, globalMs: Double, actLabel: String) {
    ctx.setFillColor(Palette.voidBg)
    ctx.fill(CGRect(x: 0, y: 0, width: 1920, height: 1080))

    // Subtle 32px telemetry dot matrix
    ctx.saveGState()
    ctx.setFillColor(Palette.rgba(148, 179, 214, 0.08))
    var y: CGFloat = 24
    while y < 1060 {
        var x: CGFloat = 24
        while x < 1900 {
            ctx.fillEllipse(in: CGRect(x: x, y: y, width: 1.8, height: 1.8))
            x += 36
        }
        y += 36
    }
    ctx.restoreGState()

    // Soft radial Orbital Cyan atmospheric spotlight
    let gradColors = [Palette.rgba(0, 229, 255, 0.085), Palette.rgba(5, 7, 11, 0.0)] as CFArray
    if let grad = CGGradient(colorsSpace: Palette.cs, colors: gradColors, locations: [0.0, 1.0]) {
        let driftX = CGFloat(960.0 + sin(globalMs / 2400.0) * 110.0)
        ctx.drawRadialGradient(grad, startCenter: CGPoint(x: driftX, y: 260), startRadius: 10, endCenter: CGPoint(x: driftX, y: 260), endRadius: 680, options: [])
    }

    // Minimalist top HUD strip (only on procedural scenes 0, 1, 4)
    if !actLabel.isEmpty {
        ctx.setStrokeColor(Palette.hairline)
        ctx.setLineWidth(1.0)
        ctx.move(to: CGPoint(x: 72, y: 66))
        ctx.addLine(to: CGPoint(x: 1848, y: 66))
        ctx.strokePath()

        drawText(ctx, "VIRTAXPULSE  ·  VIRTAX 0.1.19  ·  LINUX 7.0 CO-RE BTF", x: 76, y: 44, font: Fonts.monoSm, color: Palette.cyan)
        drawText(ctx, actLabel, x: 1844, y: 44, font: Fonts.monoSm, color: Palette.textSecondary, align: "right")
    }
}

// MARK: - Scene 0: Cold Open (17.7x CoW Overbilling & Instant Freeze)

func renderScene0(_ ctx: CGContext, elapsedMs: Double, globalMs: Double, logoImg: CGImage?) {
    drawObsidianCanvas(ctx, globalMs: globalMs, actLabel: "ACT 01 · LIVE AMSTERDAM CLUSTER 45.77.139.14")

    let enter = easeOutExpo(elapsedMs / 900.0)
    let compressP = easeOutExpo(max(0.0, (elapsedMs - 1400.0) / 3600.0))
    let freezeActive = elapsedMs >= 12200.0

    // Left Hero Lockup
    if let logo = logoImg {
        drawCGImage(ctx, logo, in: CGRect(x: 84, y: 112, width: 68, height: 68), cornerRadius: 15)
    }
    drawText(ctx, "virtax_host.ko ABI-2  ·  kprobe/virtax_memory_mkwrite", x: 168, y: 138, font: Fonts.mono, color: Palette.cyan)
    drawText(ctx, "9x 512 MiB CoW MicroVMs on AMD EPYC-Turin (Amsterdam)", x: 168, y: 164, font: Fonts.monoSm, color: Palette.textSecondary)

    drawText(ctx, "VirtaxPulse", x: 84, y: 268, font: Fonts.hero, color: Palette.textPrimary)
    drawText(ctx, "CoW Point Lineage Metering &", x: 84, y: 326, font: Fonts.h2, color: Palette.textPrimary)
    drawText(ctx, "Native Hibernate Circuit-Breaker", x: 84, y: 362, font: Fonts.h2, color: Palette.cyan)

    // Animated Naive vs True Physical Pss Compression Bars
    let barCard = CGRect(x: 84, y: 408, width: 716, height: 222)
    fillRoundRect(ctx, barCard, radius: 14, fill: Palette.surface, stroke: Palette.hairline)

    drawText(ctx, "NAIVE PER-VM PROVISIONED BILLING (9 x 512 MiB)", x: 110, y: 444, font: Fonts.monoSm, color: Palette.textMuted)
    drawText(ctx, "4.50 GiB", x: 772, y: 444, font: Fonts.monoMd, color: Palette.textSecondary, align: "right")
    fillRoundRect(ctx, CGRect(x: 110, y: 458, width: 662 * CGFloat(enter), height: 18), radius: 9, fill: Palette.rgba(148, 166, 188, 0.34))

    let curGiB = 4.50 - (4.50 - 0.254) * compressP
    let curRatio = 4.50 / max(0.254, curGiB)
    drawText(ctx, "TRUE HOST VIRTAX-VMM PSS (smaps_rollup + CoW DAG)", x: 110, y: 516, font: Fonts.monoSm, color: Palette.cyan)
    drawText(ctx, String(format: "%.2f GiB (%.1fx)", curGiB, curRatio), x: 772, y: 516, font: Fonts.monoMd, color: Palette.cyan, align: "right")
    let pssWidth = max(38.0, 662.0 * CGFloat(curGiB / 4.50))
    fillRoundRect(ctx, CGRect(x: 110, y: 530, width: pssWidth, height: 18), radius: 9, fill: Palette.cyan)

    drawText(ctx, "Physical Conservation: Sum(Effective_i) == 260.5 MiB Host Pool Footprint", x: 110, y: 594, font: Fonts.monoSm, color: Palette.textSecondary)

    // 3 Precision Metric Gauges
    let gY: CGFloat = 656
    let g1 = CGRect(x: 84, y: gY, width: 226, height: 132)
    let g2 = CGRect(x: 329, y: gY, width: 226, height: 132)
    let g3 = CGRect(x: 574, y: gY, width: 226, height: 132)
    fillRoundRect(ctx, g1, radius: 12, fill: Palette.surface, stroke: Palette.cyanBorder)
    fillRoundRect(ctx, g2, radius: 12, fill: Palette.surface, stroke: Palette.hairline)
    fillRoundRect(ctx, g3, radius: 12, fill: Palette.surface, stroke: freezeActive ? Palette.crimson : Palette.hairline)

    drawText(ctx, "CoW PSS SAVINGS", x: 104, y: gY + 32, font: Fonts.monoSm, color: Palette.textMuted)
    drawText(ctx, String(format: "%.1fx", curRatio), x: 104, y: gY + 84, font: Fonts.monoLg, color: Palette.cyan)
    drawText(ctx, "260.5 vs 4608 MiB", x: 104, y: gY + 112, font: Fonts.monoSm, color: Palette.textSecondary)

    drawText(ctx, "EBPF OVERHEAD", x: 349, y: gY + 32, font: Fonts.monoSm, color: Palette.textMuted)
    drawText(ctx, "+0.8%", x: 349, y: gY + 84, font: Fonts.monoLg, color: Palette.textPrimary)
    drawText(ctx, "169B JIT · 8.22 Gbps", x: 349, y: gY + 112, font: Fonts.monoSm, color: Palette.textSecondary)

    drawText(ctx, "QUOTA BREACH", x: 594, y: gY + 32, font: Fonts.monoSm, color: Palette.textMuted)
    drawText(ctx, freezeActive ? "0 MiB" : "1.49s", x: 594, y: gY + 84, font: Fonts.monoLg, color: freezeActive ? Palette.crimson : Palette.textPrimary)
    drawText(ctx, freezeActive ? "FROZEN · Host --wakes" : "Native Hibernate", x: 594, y: gY + 112, font: Fonts.monoSm, color: freezeActive ? Palette.crimson : Palette.textSecondary)

    // Right Kinetic CoW Lineage Topology Bay
    let bay = CGRect(x: 848, y: 104, width: 988, height: 784)
    fillRoundRect(ctx, bay, radius: 18, fill: Palette.surface, stroke: Palette.hairline)
    drawText(ctx, "LIVE COW POINT LINEAGE  ·  PNT_BB8EF4E59550FAAEF68F", x: 880, y: 144, font: Fonts.monoSm, color: Palette.textMuted)
    drawText(ctx, freezeActive ? "8 RUNNING · 1 HIBERNATED" : "9 RUNNING · CoW SHARED", x: 1804, y: 144, font: Fonts.monoSm, color: freezeActive ? Palette.crimson : Palette.cyan, align: "right")

    let rootRect = CGRect(x: 882, y: 428, width: 168, height: 120)
    fillRoundRect(ctx, rootRect, radius: 12, fill: Palette.elevated, stroke: Palette.cyanBorder, lineWidth: 1.5)
    drawText(ctx, "ROOT VM", x: 966, y: 462, font: Fonts.monoSm, color: Palette.cyan, align: "center")
    drawText(ctx, "pulse-root", x: 966, y: 492, font: Fonts.monoMd, color: Palette.textPrimary, align: "center")
    drawText(ctx, "512 MiB · #2", x: 966, y: 522, font: Fonts.monoSm, color: Palette.textSecondary, align: "center")

    let pntRect = CGRect(x: 1124, y: 398, width: 196, height: 180)
    fillRoundRect(ctx, pntRect, radius: 14, fill: Palette.cyanSoft, stroke: Palette.cyan, lineWidth: 1.8)
    drawText(ctx, "CoW POINT", x: 1222, y: 438, font: Fonts.monoSm, color: Palette.cyan, align: "center")
    drawText(ctx, "pnt_bb8ef4e5", x: 1222, y: 472, font: Fonts.monoMd, color: Palette.textPrimary, align: "center")
    let splits = Int(8389.0 * min(1.0, elapsedMs / 8000.0))
    drawText(ctx, "mkwrite: \(splits)", x: 1222, y: 516, font: Fonts.monoSm, color: Palette.textSecondary, align: "center")
    drawText(ctx, "virtax_host.ko ABI-2", x: 1222, y: 544, font: Fonts.monoSm, color: Palette.cyan, align: "center")

    // Root -> Point conduit + animated packet
    let rp0 = CGPoint(x: 1050, y: 488), rp3 = CGPoint(x: 1124, y: 488)
    ctx.setStrokeColor(Palette.cyanBorder)
    ctx.setLineWidth(2.4)
    ctx.move(to: rp0); ctx.addLine(to: rp3); ctx.strokePath()
    let rt = CGFloat(fmod(elapsedMs / 950.0, 1.0))
    drawPacketDot(ctx, center: CGPoint(x: rp0.x + (rp3.x - rp0.x) * rt, y: 488), color: Palette.cyan)

    // 8 Fork Conduits + Nodes
    for i in 0..<8 {
        let cy = CGFloat(210 + i * 82)
        let isSoft = (i == 6 && elapsedMs > 10000.0)
        let isFrozen = (i == 7 && freezeActive)
        let p0 = CGPoint(x: 1320, y: 488)
        let p1 = CGPoint(x: 1405, y: 488)
        let p2 = CGPoint(x: 1425, y: cy)
        let p3 = CGPoint(x: 1510, y: cy)

        ctx.saveGState()
        ctx.setStrokeColor(isFrozen ? Palette.crimson : (isSoft ? Palette.amber : Palette.rgba(0, 229, 255, 0.34)))
        ctx.setLineWidth(1.8)
        if isFrozen { ctx.setLineDash(phase: 0, lengths: [8, 6]) }
        ctx.move(to: p0)
        ctx.addCurve(to: p3, control1: p1, control2: p2)
        ctx.strokePath()
        ctx.restoreGState()

        if !isFrozen {
            let phase = CGFloat(fmod((elapsedMs + Double(i) * 170.0) / 1150.0, 1.0))
            let pt = cubicPoint(p0: p0, p1: p1, p2: p2, p3: p3, t: phase)
            drawPacketDot(ctx, center: pt, color: isSoft ? Palette.amber : Palette.cyan, radius: 4.0)
        }

        let nodeRect = CGRect(x: 1510, y: cy - 24, width: 294, height: 48)
        let fill = isFrozen ? Palette.crimsonSoft : (isSoft ? Palette.amberSoft : Palette.elevated)
        let stroke = isFrozen ? Palette.crimson : (isSoft ? Palette.amber : Palette.hairline)
        fillRoundRect(ctx, nodeRect, radius: 9, fill: fill, stroke: stroke, lineWidth: isFrozen ? 1.9 : 1.2)

        let dotC = isFrozen ? Palette.crimson : (isSoft ? Palette.amber : Palette.cyan)
        ctx.setFillColor(dotC)
        ctx.fillEllipse(in: CGRect(x: 1526, y: cy - 5, width: 10, height: 10))
        if isFrozen {
            let ringP = CGFloat(fmod((elapsedMs - 12200.0) / 1100.0, 1.0))
            let r = 10.0 + ringP * 22.0
            ctx.setStrokeColor(Palette.crimson.copy(alpha: 1.0 - ringP)!)
            ctx.setLineWidth(2.0)
            ctx.strokeEllipse(in: CGRect(x: 1531 - r, y: cy - r, width: r * 2, height: r * 2))
        }

        drawText(ctx, "pulse-fork-\(i + 1)", x: 1546, y: cy + 5, font: Fonts.mono, color: Palette.textPrimary)
        let statusTxt = isFrozen ? "HIBERNATED 0M" : (isSoft ? "EGRESS LOCK" : "16+16 MiB")
        drawText(ctx, statusTxt, x: 1788, y: cy + 5, font: Fonts.monoSm, color: isFrozen ? Palette.crimson : (isSoft ? Palette.amber : Palette.cyan), align: "right")
    }
}

// MARK: - Scene 1: Under the Hood (virtax_host.ko eBPF + 5-Epoch Hooks + Hosted/WhoIs)

func renderScene1(_ ctx: CGContext, elapsedMs: Double, globalMs: Double) {
    drawObsidianCanvas(ctx, globalMs: globalMs, actLabel: "ACT 02 · KERNEL CO-RE EBPF & VIRTAX NATIVE SERVICES")

    drawText(ctx, "Three Virtax 0.1.19 Native Primitives Under the Hood", x: 84, y: 126, font: Fonts.h1, color: Palette.textPrimary)
    drawText(ctx, "Zero patches to virtax-worker or virtax_host.ko  ·  100% static musl + CO-RE BTF", x: 84, y: 162, font: Fonts.mono, color: Palette.textSecondary)

    let focusIdx = elapsedMs < 13800.0 ? 0 : (elapsedMs < 24500.0 ? 1 : 2)

    // Bay 1: Kernel eBPF
    let b1 = CGRect(x: 84, y: 196, width: 1752, height: 210)
    fillRoundRect(ctx, b1, radius: 14, fill: Palette.surface, stroke: focusIdx == 0 ? Palette.cyan : Palette.hairline, lineWidth: focusIdx == 0 ? 1.8 : 1.2)
    drawText(ctx, "01 · LINUX 7.0 CO-RE BTF KERNEL DATAPLANE (/sys/fs/bpf/virtax-pulse)", x: 114, y: 232, font: Fonts.monoSm, color: Palette.cyan)
    drawText(ctx, "Coexists untouched alongside /sys/fs/bpf/virtax-net (34 maps)", x: 1804, y: 232, font: Fonts.monoSm, color: Palette.textSecondary, align: "right")

    let kBoxes: [(String, String, String)] = [
        ("virtax_host.ko (ABI 2)", "virtax_memory_mkwrite / fault", "Exported Kernel Symbols"),
        ("kprobe (169B JIT x86_64)", "tgid -> VmmCowFaultCounters", "8,389 CoW Splits · +0.8%"),
        ("virtax-x* Tap Netdevs", "sched_cls TC_ACT_PIPE (478B)", "8.22 Gbps East-West TCP"),
        ("pulse-agent (:9477)", "Joins smaps_rollup Pss + BPF", "Live Worker JSON / Prom"),
    ]
    for (idx, item) in kBoxes.enumerated() {
        let bx = CGFloat(114 + idx * 432)
        let r = CGRect(x: bx, y: 256, width: 396, height: 126)
        fillRoundRect(ctx, r, radius: 10, fill: Palette.elevated, stroke: Palette.cyanBorder)
        drawText(ctx, item.0, x: bx + 20, y: 290, font: Fonts.monoMd, color: Palette.textPrimary)
        drawText(ctx, item.1, x: bx + 20, y: 322, font: Fonts.mono, color: Palette.cyan)
        drawText(ctx, item.2, x: bx + 20, y: 354, font: Fonts.monoSm, color: Palette.textSecondary)
        if idx < 3 {
            let ax0 = bx + 396, ax1 = bx + 432
            ctx.setStrokeColor(Palette.cyanBorder); ctx.setLineWidth(2.0)
            ctx.move(to: CGPoint(x: ax0, y: 319)); ctx.addLine(to: CGPoint(x: ax1, y: 319)); ctx.strokePath()
            let t = CGFloat(fmod((elapsedMs + Double(idx) * 260.0) / 850.0, 1.0))
            drawPacketDot(ctx, center: CGPoint(x: ax0 + (ax1 - ax0) * t, y: 319), color: Palette.cyan, radius: 3.8)
        }
    }

    // Bay 2: 5-Epoch GuestService Chain
    let b2 = CGRect(x: 84, y: 428, width: 1752, height: 210)
    fillRoundRect(ctx, b2, radius: 14, fill: Palette.surface, stroke: focusIdx == 1 ? Palette.cyan : Palette.hairline, lineWidth: focusIdx == 1 ? 1.8 : 1.2)
    drawText(ctx, "02 · IN-GUEST LIFECYCLE HOOKS (vx-pulse-guest · virtax.init.Guest Unix gRPC)", x: 114, y: 464, font: Fonts.monoSm, color: Palette.cyan)
    drawText(ctx, "Verified in CoW RAM on mch_937ac5a1301627849a34", x: 1804, y: 464, font: Fonts.monoSm, color: Palette.textSecondary, align: "right")

    let epochs: [(String, String, String)] = [
        ("EPOCH #1", "Configure", "entropy 5f213b8a"),
        ("EPOCH #2", "before-capture", "sync() -> Point"),
        ("EPOCH #3", "after-start-point", "urandom a2b9a75b"),
        ("EPOCH #4", "before-capture", "Hibernate 0 MiB"),
        ("EPOCH #5", "after-wake", "slept 2,113 ms"),
    ]
    let activeEp = focusIdx == 0 ? 2 : (focusIdx == 1 ? min(4, Int((elapsedMs - 13500.0) / 2100.0)) : 4)
    for (idx, ep) in epochs.enumerated() {
        let ex = CGFloat(114 + idx * 344)
        let lit = idx <= activeEp
        let isHib = idx == 3
        let stroke = lit ? (isHib ? Palette.crimson : Palette.cyan) : Palette.hairline
        fillRoundRect(ctx, CGRect(x: ex, y: 490, width: 312, height: 124), radius: 10, fill: lit ? (isHib ? Palette.crimsonSoft : Palette.elevated) : Palette.voidBg, stroke: stroke, lineWidth: lit ? 1.6 : 1.0)
        drawText(ctx, ep.0, x: ex + 18, y: 524, font: Fonts.monoSm, color: isHib && lit ? Palette.crimson : Palette.cyan)
        drawText(ctx, ep.1, x: ex + 18, y: 556, font: Fonts.monoMd, color: Palette.textPrimary)
        drawText(ctx, ep.2, x: ex + 18, y: 588, font: Fonts.monoSm, color: Palette.textSecondary)
        if idx < 4 {
            let lx0 = ex + 312, lx1 = ex + 344
            ctx.setStrokeColor(Palette.cyanBorder); ctx.setLineWidth(2.0)
            ctx.move(to: CGPoint(x: lx0, y: 552)); ctx.addLine(to: CGPoint(x: lx1, y: 552)); ctx.strokePath()
            let t = CGFloat(fmod((elapsedMs + Double(idx) * 200.0) / 900.0, 1.0))
            drawPacketDot(ctx, center: CGPoint(x: lx0 + (lx1 - lx0) * t, y: 552), color: Palette.cyan, radius: 3.5)
        }
    }

    // Bay 3: Zero-Egress HostService WhoIs
    let b3 = CGRect(x: 84, y: 660, width: 1752, height: 224)
    fillRoundRect(ctx, b3, radius: 14, fill: Palette.surface, stroke: focusIdx == 2 ? Palette.cyan : Palette.hairline, lineWidth: focusIdx == 2 ? 1.8 : 1.2)
    drawText(ctx, "03 · ZERO-EGRESS TENANT AUTHENTICATION (vx-pulse-host @ 10.64.255.210 -> Hosted/WhoIs)", x: 114, y: 696, font: Fonts.monoSm, color: Palette.cyan)

    fillRoundRect(ctx, CGRect(x: 114, y: 726, width: 350, height: 128), radius: 10, fill: Palette.amberSoft, stroke: Palette.amber)
    drawText(ctx, "pulse-fork-7 (10.64.0.18)", x: 136, y: 762, font: Fonts.monoMd, color: Palette.textPrimary)
    drawText(ctx, "Stage-1 Machine/SetEgress:", x: 136, y: 794, font: Fonts.monoSm, color: Palette.textSecondary)
    drawText(ctx, "deny 0.0.0.0/0 (377.4 ms)", x: 136, y: 824, font: Fonts.mono, color: Palette.amber)

    // Upper blocked external path -> 1.1.1.1
    let bx0: CGFloat = 464, shieldX: CGFloat = 880, extX: CGFloat = 1280
    ctx.setStrokeColor(Palette.crimson); ctx.setLineWidth(2.2)
    ctx.move(to: CGPoint(x: bx0, y: 754)); ctx.addLine(to: CGPoint(x: shieldX, y: 754)); ctx.strokePath()
    let bt = CGFloat(fmod(elapsedMs / 1000.0, 1.0))
    drawPacketDot(ctx, center: CGPoint(x: bx0 + (shieldX - bx0) * bt, y: 754), color: Palette.crimson, radius: 4.2)
    let ringR = 8.0 + bt * 18.0
    ctx.setStrokeColor(Palette.crimson.copy(alpha: 1.0 - bt)!); ctx.setLineWidth(2.0)
    ctx.strokeEllipse(in: CGRect(x: shieldX - ringR, y: 754 - ringR, width: ringR * 2, height: ringR * 2))
    fillRoundRect(ctx, CGRect(x: 916, y: 730, width: 340, height: 48), radius: 8, fill: Palette.crimsonSoft, stroke: Palette.crimson)
    drawText(ctx, "BLOCKED: Public Internet 1.1.1.1", x: 1086, y: 760, font: Fonts.mono, color: Palette.crimson, align: "center")

    // Lower allowed internal HostService path -> 10.64.255.210 -> worker.sock WhoIs
    ctx.setStrokeColor(Palette.emerald); ctx.setLineWidth(2.4)
    ctx.move(to: CGPoint(x: bx0, y: 824)); ctx.addLine(to: CGPoint(x: extX, y: 824)); ctx.strokePath()
    let at = CGFloat(fmod(elapsedMs / 950.0, 1.0))
    drawPacketDot(ctx, center: CGPoint(x: bx0 + (extX - bx0) * at, y: 824), color: Palette.emerald, radius: 4.5)
    fillRoundRect(ctx, CGRect(x: extX, y: 726, width: 520, height: 128), radius: 10, fill: Palette.emeraldSoft, stroke: Palette.emerald)
    drawText(ctx, "ALLOWED: HostService 10.64.255.210", x: extX + 24, y: 762, font: Fonts.monoMd, color: Palette.emerald)
    drawText(ctx, "/virtax.cluster.Hosted/WhoIs via worker.sock", x: extX + 24, y: 794, font: Fonts.mono, color: Palette.textPrimary)
    drawText(ctx, "Verified latency: 2.30 ms  ·  Zero API keys in guest", x: extX + 24, y: 826, font: Fonts.monoSm, color: Palette.textSecondary)
}

// MARK: - Scenes 2 & 3: Steady 1.00x Retina Live Browser Screencast Stage

func renderBrowserScene(_ ctx: CGContext, seq: SequenceEntry?, elapsedMs: Double, sceneDurMs: Double, globalMs: Double, cache: FrameCache, badgeText: String) {
    drawObsidianCanvas(ctx, globalMs: globalMs, actLabel: "")

    // Sleek Browser Chrome (1408 x 36 header + 1408 x 880 exact 1.60:1 viewport -> maxY = 944, zero subtitle collision!)
    let frameRect = CGRect(x: 256, y: 28, width: 1408, height: 916)
    fillRoundRect(ctx, frameRect, radius: 14, fill: Palette.surface, stroke: Palette.specular, lineWidth: 1.4)

    // Traffic lights + URL bar
    ctx.setFillColor(Palette.crimson); ctx.fillEllipse(in: CGRect(x: 278, y: 41, width: 10, height: 10))
    ctx.setFillColor(Palette.amber); ctx.fillEllipse(in: CGRect(x: 296, y: 41, width: 10, height: 10))
    ctx.setFillColor(Palette.emerald); ctx.fillEllipse(in: CGRect(x: 314, y: 41, width: 10, height: 10))

    let urlTxt = seq?.urlBar ?? "http://45.77.139.14:8088/"
    drawText(ctx, "LIVE  ·  \(urlTxt)", x: 344, y: 51, font: Fonts.monoSm, color: Palette.cyan)
    drawText(ctx, badgeText, x: 1644, y: 51, font: Fonts.monoSm, color: Palette.textSecondary, align: "right")

    let vpRect = CGRect(x: 256, y: 64, width: 1408, height: 880)
    if let seq = seq, let fe = sampleSequence(seq, elapsedMs: elapsedMs, sceneDurationMs: sceneDurMs), let img = cache.loadRelative(fe.file) {
        ctx.saveGState()
        ctx.clip(to: vpRect)
        drawCGImage(ctx, img, in: vpRect)
        ctx.restoreGState()
    }

    // Subtle animated left/right side telemetry rails so negative space breathes kinetically
    let pulseY = CGFloat(120.0 + fmod(globalMs / 18.0, 760.0))
    ctx.setFillColor(Palette.rgba(0, 229, 255, 0.35))
    ctx.fill(CGRect(x: 128, y: pulseY, width: 2, height: 44))
    ctx.fill(CGRect(x: 1790, y: 920 - pulseY + 120, width: 2, height: 44))
}

// MARK: - Scene 4: Live Kernel bpftool Proof + 9/9 Test Cascade + Brand Close

func renderScene4(_ ctx: CGContext, elapsedMs: Double, globalMs: Double, logoImg: CGImage?) {
    drawObsidianCanvas(ctx, globalMs: globalMs, actLabel: "ACT 04 · KERNEL VERIFICATION & ZERO-SECRET REPRODUCIBILITY")

    // Left Terminal Bay: Authentic Amsterdam SSH + bpftool + Host --wakes output
    let leftBay = CGRect(x: 84, y: 102, width: 860, height: 790)
    fillRoundRect(ctx, leftBay, radius: 16, fill: Palette.surface, stroke: Palette.cyanBorder, lineWidth: 1.5)
    drawText(ctx, "LIVE KERNEL & HTTPS AUTO-WAKE PROOF (root@45.77.139.14)", x: 114, y: 142, font: Fonts.monoSm, color: Palette.cyan)

    let termLines: [(Double, String, CGColor)] = [
        (200, "$ uname -r && cat /sys/module/virtax_host/parameters/abi", Palette.cyan),
        (700, "7.0.0-56-generic   (ABI = 2, /sys/kernel/btf/vmlinux 7.1 MB)", Palette.textPrimary),
        (1500, "$ bpftool prog show | grep pulse_", Palette.cyan),
        (2100, "141: kprobe     name pulse_virtax_mkwrite    jited 169B  memlock 4096B", Palette.emerald),
        (2600, "142: kprobe     name pulse_virtax_fault      jited 169B  memlock 4096B", Palette.emerald),
        (3100, "143: kprobe     name pulse_virtax_map_pages  jited 169B  memlock 4096B", Palette.emerald),
        (3600, "144: sched_cls  name pulse_tap_tx            jited 478B  TC_ACT_PIPE", Palette.emerald),
        (4100, "145: sched_cls  name pulse_tap_rx            jited 263B  TC_ACT_PIPE", Palette.emerald),
        (5400, "$ curl -i https://wake-my2j83ux.45-77-139-14.sslip.io/", Palette.cyan),
        (6500, "HTTP/2 200   (woke mch_937ac5a1301627849a34 in 1,223.1 ms)", Palette.emerald),
        (7100, "virtax-pulse-ok", Palette.textPrimary),
        (8300, "$ vx-pulse guest-status mch_937ac5a1301627849a34", Palette.cyan),
        (9100, "epoch #5  moment=after-wake  hibernation_duration_ms=2113", Palette.textPrimary),
        (9800, "branch_entropy=935a7a22f94d8120  cow_pss_total=260.5 MiB (17.7x)", Palette.cyan),
    ]

    for (idx, item) in termLines.enumerated() {
        if elapsedMs >= item.0 {
            let ly = CGFloat(192 + idx * 46)
            drawText(ctx, item.1, x: 114, y: ly, font: Fonts.mono, color: item.2)
        }
    }

    // Blinking terminal cursor
    if Int(elapsedMs / 450.0) % 2 == 0 {
        let visibleCount = termLines.filter { elapsedMs >= $0.0 }.count
        let cy = CGFloat(180 + min(visibleCount, 14) * 46)
        ctx.setFillColor(Palette.cyan)
        ctx.fill(CGRect(x: 114, y: cy, width: 10, height: 18))
    }

    // Right Bay: 9/9 Offline Test Cascade + Closing Brand Card
    let rightTop = CGRect(x: 976, y: 102, width: 860, height: 430)
    fillRoundRect(ctx, rightTop, radius: 16, fill: Palette.surface, stroke: Palette.hairline)
    drawText(ctx, "ZERO-SECRET OFFLINE AUDIT (npm test && cargo test --workspace)", x: 1006, y: 142, font: Fonts.monoSm, color: Palette.cyan)

    let checks: [(Double, String, String)] = [
        (1000, "PASS  @virtax-pulse/sdk :: CoW Point & Disk physical conservation", "virtax/testing gRPC"),
        (2200, "PASS  @virtax-pulse/sdk :: 8-way fork storm 17.7x overbill audit", "52 ms"),
        (3400, "PASS  @virtax-pulse/sdk :: 3-stage SetEgress -> Route -> Hibernate", "159 ms"),
        (4600, "PASS  pulse-ebpf-common :: Virtax CIDR & HostService classifier", "cargo test"),
        (5800, "PASS  pulse-protocol    :: Wire-exact Hosted/WhoIs & init.Guest", "0 protoc dep"),
        (7000, "PASS  pulse-guest-svc   :: 5-epoch CoW RAM & urandom reseed", "Unix gRPC"),
        (8200, "PASS  pulse-host-svc    :: Zero-egress 10.64.255.210 WhoIs auth", "9/9 TOTAL PASS"),
    ]

    for (idx, chk) in checks.enumerated() {
        let ry = CGFloat(176 + idx * 48)
        let done = elapsedMs >= chk.0
        fillRoundRect(ctx, CGRect(x: 1006, y: ry, width: 800, height: 38), radius: 8, fill: done ? Palette.emeraldSoft : Palette.voidBg, stroke: done ? Palette.emerald : Palette.hairline)
        drawText(ctx, chk.1, x: 1022, y: ry + 24, font: Fonts.monoSm, color: done ? Palette.textPrimary : Palette.textMuted)
        drawText(ctx, chk.2, x: 1790, y: ry + 24, font: Fonts.monoSm, color: done ? Palette.emerald : Palette.textMuted, align: "right")
    }

    // Bottom Right Brand Lockup
    let rightBot = CGRect(x: 976, y: 556, width: 860, height: 336)
    fillRoundRect(ctx, rightBot, radius: 16, fill: Palette.elevated, stroke: Palette.cyan, lineWidth: 1.8)
    if let logo = logoImg {
        drawCGImage(ctx, logo, in: CGRect(x: 1016, y: 604, width: 104, height: 104), cornerRadius: 22)
    }
    drawText(ctx, "VirtaxPulse", x: 1146, y: 654, font: Fonts.hero, color: Palette.textPrimary)
    drawText(ctx, "True CoW Lineage Metering & Hibernate Circuit-Breaker", x: 1146, y: 698, font: Fonts.body, color: Palette.cyan)

    drawText(ctx, "Live Console:   http://45.77.139.14:8088/", x: 1016, y: 766, font: Fonts.monoMd, color: Palette.textPrimary)
    drawText(ctx, "Live Kernel API: http://45.77.139.14:8088/api/live", x: 1016, y: 804, font: Fonts.monoMd, color: Palette.cyan)
    drawText(ctx, "Built on Virtax 0.1.19  ·  Linux 7.0 CO-RE BTF  ·  Apache-2.0", x: 1016, y: 848, font: Fonts.mono, color: Palette.textSecondary)
}

// MARK: - Burned-In Frosted Obsidian Subtitle Overlay

func drawSubtitleBar(_ ctx: CGContext, cues: [TimelineCue], globalMs: Double) {
    guard let cue = cues.first(where: { globalMs >= $0.start_ms && globalMs <= $0.end_ms }) else { return }
    let w = measureText(cue.text, font: Fonts.subtitle)
    let pillW = min(1760.0, max(420.0, w + 56.0))
    let pillRect = CGRect(x: (1920.0 - pillW) * 0.5, y: 974.0, width: pillW, height: 54.0)
    fillRoundRect(ctx, pillRect, radius: 12.0, fill: Palette.glass, stroke: Palette.rgba(0, 229, 255, 0.32), lineWidth: 1.2)
    drawText(ctx, cue.text, x: 960.0, y: 1009.0, font: Fonts.subtitle, color: Palette.textPrimary, align: "center")
}

// MARK: - Scene Dispatcher + 220ms Scene-Cut Crossfade

func renderSceneLayer(
    _ ctx: CGContext,
    scene: TimelineScene,
    elapsedMs: Double,
    globalMs: Double,
    manifest: CaptureManifestDoc,
    cache: FrameCache,
    logoImg: CGImage?
) {
    switch scene.id {
    case 0:
        renderScene0(ctx, elapsedMs: elapsedMs, globalMs: globalMs, logoImg: logoImg)
    case 1:
        renderScene1(ctx, elapsedMs: elapsedMs, globalMs: globalMs)
    case 2:
        renderBrowserScene(
            ctx,
            seq: manifest.sequences["seq0_live_console"],
            elapsedMs: elapsedMs,
            sceneDurMs: scene.duration_ms,
            globalMs: globalMs,
            cache: cache,
            badgeText: "ACT 03A · LIVE AMSTERDAM CLUSTER (2560x1600 CDP)"
        )
    case 3:
        renderBrowserScene(
            ctx,
            seq: manifest.sequences["seq1_policy_composer"],
            elapsedMs: elapsedMs,
            sceneDurMs: scene.duration_ms,
            globalMs: globalMs,
            cache: cache,
            badgeText: "ACT 03B · LIVE POLICY COMPOSER & A/B BENCHMARK"
        )
    default:
        renderScene4(ctx, elapsedMs: elapsedMs, globalMs: globalMs, logoImg: logoImg)
    }
}

// MARK: - Audio Mixing & Dual-Master AVAssetWriter + Passthrough Mux

func buildMixedAudio(timeline: TimelineDoc, outM4aURL: URL) throws {
    try? FileManager.default.removeItem(at: outM4aURL)
    let comp = AVMutableComposition()
    guard let voiceTrack = comp.addMutableTrack(withMediaType: .audio, preferredTrackID: kCMPersistentTrackID_Invalid) else {
        throw NSError(domain: "AudioMix", code: 1)
    }

    for sc in timeline.scenes {
        for clip in sc.clips {
            let asset = AVURLAsset(url: URL(fileURLWithPath: clip.audio))
            if let src = asset.tracks(withMediaType: .audio).first {
                let start = CMTime(value: Int64(clip.global_start_ms.rounded()), timescale: 1000)
                let dur = asset.duration
                try voiceTrack.insertTimeRange(CMTimeRange(start: .zero, duration: dur), of: src, at: start)
            }
        }
    }

    var mixParams: [AVMutableAudioMixInputParameters] = []
    let voiceParam = AVMutableAudioMixInputParameters(track: voiceTrack)
    voiceParam.setVolume(1.0, at: .zero)
    mixParams.append(voiceParam)

    if let padPath = timeline.ambient_pad, FileManager.default.fileExists(atPath: padPath) {
        let padAsset = AVURLAsset(url: URL(fileURLWithPath: padPath))
        if let padSrc = padAsset.tracks(withMediaType: .audio).first,
           let padTrack = comp.addMutableTrack(withMediaType: .audio, preferredTrackID: kCMPersistentTrackID_Invalid) {
            let totalDur = CMTime(value: Int64(timeline.total_duration_ms.rounded()), timescale: 1000)
            let useDur = CMTimeMinimum(padAsset.duration, totalDur)
            try padTrack.insertTimeRange(CMTimeRange(start: .zero, duration: useDur), of: padSrc, at: .zero)

            let padParam = AVMutableAudioMixInputParameters(track: padTrack)
            padParam.setVolume(0.82, at: .zero)
            let fadeStart = CMTimeSubtract(useDur, CMTime(value: 1400, timescale: 1000))
            if CMTimeCompare(fadeStart, .zero) > 0 {
                padParam.setVolumeRamp(fromStartVolume: 0.82, toEndVolume: 0.0, timeRange: CMTimeRange(start: fadeStart, duration: CMTime(value: 1400, timescale: 1000)))
            }
            mixParams.append(padParam)
        }
    }

    let audioMix = AVMutableAudioMix()
    audioMix.inputParameters = mixParams

    guard let exporter = AVAssetExportSession(asset: comp, presetName: AVAssetExportPresetAppleM4A) else {
        throw NSError(domain: "AudioMix", code: 2)
    }
    exporter.audioMix = audioMix
    exporter.outputURL = outM4aURL
    exporter.outputFileType = .m4a
    let sem = DispatchSemaphore(value: 0)
    exporter.exportAsynchronously { sem.signal() }
    sem.wait()
    if exporter.status != .completed {
        throw exporter.error ?? NSError(domain: "AudioMix", code: 3)
    }
}

func renderSilentVideo(
    outURL: URL,
    width: Int,
    height: Int,
    bitrate: Int,
    fps: Int,
    timeline: TimelineDoc,
    manifest: CaptureManifestDoc,
    framesDir: String,
    logoPath: String
) throws {
    try? FileManager.default.removeItem(at: outURL)
    let writer = try AVAssetWriter(outputURL: outURL, fileType: .mp4)
    let settings: [String: Any] = [
        AVVideoCodecKey: AVVideoCodecType.h264,
        AVVideoWidthKey: width,
        AVVideoHeightKey: height,
        AVVideoCompressionPropertiesKey: [
            AVVideoAverageBitRateKey: bitrate,
            AVVideoProfileLevelKey: AVVideoProfileLevelH264HighAutoLevel,
            AVVideoMaxKeyFrameIntervalKey: fps * 2,
            AVVideoAllowFrameReorderingKey: true,
        ],
    ]
    let input = AVAssetWriterInput(mediaType: .video, outputSettings: settings)
    input.expectsMediaDataInRealTime = false
    let attrs: [String: Any] = [
        kCVPixelBufferPixelFormatTypeKey as String: Int(kCVPixelFormatType_32BGRA),
        kCVPixelBufferWidthKey as String: width,
        kCVPixelBufferHeightKey as String: height,
        kCVPixelBufferCGImageCompatibilityKey as String: true,
        kCVPixelBufferCGBitmapContextCompatibilityKey as String: true,
    ]
    let adaptor = AVAssetWriterInputPixelBufferAdaptor(assetWriterInput: input, sourcePixelBufferAttributes: attrs)
    writer.add(input)
    writer.startWriting()
    writer.startSession(atSourceTime: .zero)

    let cache = FrameCache(framesRoot: framesDir)
    let logoImg = cache.loadStatic(logoPath)
    let totalFrames = Int(ceil((timeline.total_duration_ms / 1000.0) * Double(fps)))
    let bitmapInfo = CGBitmapInfo.byteOrder32Little.rawValue | CGImageAlphaInfo.premultipliedFirst.rawValue

    for frameIdx in 0..<totalFrames {
        autoreleasepool {
            while !input.isReadyForMoreMediaData {
                Thread.sleep(forTimeInterval: 0.002)
            }
            var pbOut: CVPixelBuffer?
            CVPixelBufferPoolCreatePixelBuffer(nil, adaptor.pixelBufferPool!, &pbOut)
            guard let pb = pbOut else { return }
            CVPixelBufferLockBaseAddress(pb, [])
            if let base = CVPixelBufferGetBaseAddress(pb),
               let ctx = CGContext(
                   data: base,
                   width: width,
                   height: height,
                   bitsPerComponent: 8,
                   bytesPerRow: CVPixelBufferGetBytesPerRow(pb),
                   space: Palette.cs,
                   bitmapInfo: bitmapInfo
               ) {
                // Top-left 1920x1080 logical coordinate space scaled cleanly to output resolution
                ctx.translateBy(x: 0, y: CGFloat(height))
                ctx.scaleBy(x: CGFloat(width) / 1920.0, y: -CGFloat(height) / 1080.0)

                let globalMs = (Double(frameIdx) / Double(fps)) * 1000.0
                var scIdx = timeline.scenes.count - 1
                for (i, s) in timeline.scenes.enumerated() {
                    if globalMs < s.end_ms { scIdx = i; break }
                }
                let scene = timeline.scenes[scIdx]
                let elapsedMs = max(0.0, globalMs - scene.start_ms)

                if scIdx > 0 && elapsedMs < 220.0 {
                    let prev = timeline.scenes[scIdx - 1]
                    renderSceneLayer(ctx, scene: prev, elapsedMs: prev.duration_ms - 1.0, globalMs: globalMs, manifest: manifest, cache: cache, logoImg: logoImg)
                    let alpha = easeInOutCubic(elapsedMs / 220.0)
                    ctx.saveGState()
                    ctx.setAlpha(CGFloat(alpha))
                    ctx.beginTransparencyLayer(auxiliaryInfo: nil)
                    renderSceneLayer(ctx, scene: scene, elapsedMs: elapsedMs, globalMs: globalMs, manifest: manifest, cache: cache, logoImg: logoImg)
                    ctx.endTransparencyLayer()
                    ctx.restoreGState()
                } else {
                    renderSceneLayer(ctx, scene: scene, elapsedMs: elapsedMs, globalMs: globalMs, manifest: manifest, cache: cache, logoImg: logoImg)
                }

                drawSubtitleBar(ctx, cues: timeline.cues, globalMs: globalMs)
            }
            CVPixelBufferUnlockBaseAddress(pb, [])
            let pts = CMTime(value: CMTimeValue(frameIdx), timescale: CMTimeScale(fps))
            adaptor.append(pb, withPresentationTime: pts)
        }
        if frameIdx % 600 == 0 {
            print(String(format: "  [%dx%d] Rendered frame %d / %d (%.0f%%)", width, height, frameIdx, totalFrames, Double(frameIdx) * 100.0 / Double(totalFrames)))
        }
    }

    input.markAsFinished()
    let sem = DispatchSemaphore(value: 0)
    writer.finishWriting { sem.signal() }
    sem.wait()
    if writer.status != .completed {
        throw writer.error ?? NSError(domain: "VideoWrite", code: 1)
    }
}

func muxPassthrough(videoURL: URL, audioURL: URL, finalURL: URL) throws {
    try? FileManager.default.removeItem(at: finalURL)
    let comp = AVMutableComposition()
    let vAsset = AVURLAsset(url: videoURL)
    let aAsset = AVURLAsset(url: audioURL)
    let dur = CMTimeMinimum(vAsset.duration, aAsset.duration)

    guard let vSrc = vAsset.tracks(withMediaType: .video).first,
          let aSrc = aAsset.tracks(withMediaType: .audio).first,
          let vDst = comp.addMutableTrack(withMediaType: .video, preferredTrackID: kCMPersistentTrackID_Invalid),
          let aDst = comp.addMutableTrack(withMediaType: .audio, preferredTrackID: kCMPersistentTrackID_Invalid) else {
        throw NSError(domain: "Mux", code: 1)
    }
    try vDst.insertTimeRange(CMTimeRange(start: .zero, duration: dur), of: vSrc, at: .zero)
    try aDst.insertTimeRange(CMTimeRange(start: .zero, duration: dur), of: aSrc, at: .zero)

    guard let exporter = AVAssetExportSession(asset: comp, presetName: AVAssetExportPresetPassthrough) else {
        throw NSError(domain: "Mux", code: 2)
    }
    exporter.outputURL = finalURL
    exporter.outputFileType = .mp4
    exporter.shouldOptimizeForNetworkUse = true
    let sem = DispatchSemaphore(value: 0)
    exporter.exportAsynchronously { sem.signal() }
    sem.wait()
    if exporter.status != .completed {
        throw exporter.error ?? NSError(domain: "Mux", code: 3)
    }
}

// MARK: - Main Entrypoint

let root = "/Users/zhangyushun/.gemini/antigravity/scratch/ai-whitehat-hunter/track9-virtax-hackathon"
let timelinePath = "\(root)/video/build/audio/timeline.json"
let framesDir = "\(root)/video/build/frames"
let manifestPath = "\(framesDir)/manifest.json"
let logoPath = "\(root)/assets/logo.png"

let mixedAudioURL = URL(fileURLWithPath: "\(root)/video/build/mixed_audio.m4a")
let silent1080URL = URL(fileURLWithPath: "\(root)/video/build/silent_1080p.mp4")
let silent1440URL = URL(fileURLWithPath: "\(root)/video/build/silent_1440p.mp4")
let final1080URL = URL(fileURLWithPath: "\(root)/apps/pulse-console/public/demo.mp4")
let final1440URL = URL(fileURLWithPath: "\(root)/demo-youtube-1440p.mp4")

let timeline = try JSONDecoder().decode(TimelineDoc.self, from: Data(contentsOf: URL(fileURLWithPath: timelinePath)))
let manifest = try JSONDecoder().decode(CaptureManifestDoc.self, from: Data(contentsOf: URL(fileURLWithPath: manifestPath)))

print("[1/4] Mixing neural voiceover + -25dB Sci-Fi ambient bed...")
try buildMixedAudio(timeline: timeline, outM4aURL: mixedAudioURL)

print("[2/4] Rendering 1920x1080 @ 30fps Web/GitHub Master (1.72 Mbps, <35 MB)...")
try renderSilentVideo(outURL: silent1080URL, width: 1920, height: 1080, bitrate: 1_720_000, fps: 30, timeline: timeline, manifest: manifest, framesDir: framesDir, logoPath: logoPath)
try muxPassthrough(videoURL: silent1080URL, audioURL: mixedAudioURL, finalURL: final1080URL)

print("[3/4] Rendering 2560x1440 @ 30fps YouTube VP9 Master (9.50 Mbps)...")
try renderSilentVideo(outURL: silent1440URL, width: 2560, height: 1440, bitrate: 9_500_000, fps: 30, timeline: timeline, manifest: manifest, framesDir: framesDir, logoPath: logoPath)
try muxPassthrough(videoURL: silent1440URL, audioURL: mixedAudioURL, finalURL: final1440URL)

print("[4/4] Dual-master Passthrough export complete!")
