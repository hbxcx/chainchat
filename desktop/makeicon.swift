// Generate the 1024x1024 app icon (pure CoreGraphics drawing)
import AppKit
import CoreGraphics
import Foundation

let size = 1024
let outPath = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon.png"

guard let space = CGColorSpace(name: CGColorSpace.sRGB),
      let ctx = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8,
                          bytesPerRow: 0, space: space,
                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { exit(1) }
let S = CGFloat(size)

func color(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> CGColor {
    CGColor(colorSpace: space, components: [r, g, b, a])!
}

ctx.setFillColor(color(0, 0, 0, 0))
ctx.fill(CGRect(x: 0, y: 0, width: S, height: S))

// Background
let inset: CGFloat = 62
let rect = CGRect(x: inset, y: inset, width: S - inset * 2, height: S - inset * 2)
let bg = CGPath(roundedRect: rect, cornerWidth: 205, cornerHeight: 205, transform: nil)
ctx.addPath(bg)
ctx.setFillColor(color(0.031, 0.051, 0.078))
ctx.fillPath()

ctx.saveGState()
ctx.addPath(bg)
ctx.clip()
let glow = CGGradient(colorsSpace: space,
                      colors: [color(0.216, 0.878, 0.784, 0.40),
                               color(0.121, 0.624, 0.816, 0.16),
                               color(0.031, 0.051, 0.078, 0.0)] as CFArray,
                      locations: [0, 0.5, 1])!
ctx.drawRadialGradient(glow, startCenter: CGPoint(x: S * 0.5, y: S * 0.58), startRadius: 0,
                       endCenter: CGPoint(x: S * 0.5, y: S * 0.58), endRadius: S * 0.62, options: [])
ctx.restoreGState()

// Chat bubble (gradient fill)
let bubble = CGRect(x: 176, y: 318, width: 672, height: 452)
let bpath = CGMutablePath()
bpath.addRoundedRect(in: bubble, cornerWidth: 120, cornerHeight: 120)
ctx.saveGState()
ctx.addPath(bpath)
let g = CGGradient(colorsSpace: space,
                   colors: [color(0.216, 0.878, 0.784), color(0.129, 0.647, 0.839)] as CFArray,
                   locations: [0, 1])!
ctx.clip()
ctx.drawLinearGradient(g, start: CGPoint(x: bubble.minX, y: bubble.maxY),
                       end: CGPoint(x: bubble.maxX, y: bubble.minY), options: [])
ctx.restoreGState()

// Bubble tail
let tail = CGMutablePath()
tail.move(to: CGPoint(x: 330, y: 350))
tail.addQuadCurve(to: CGPoint(x: 268, y: 214), control: CGPoint(x: 292, y: 286))
tail.addQuadCurve(to: CGPoint(x: 470, y: 350), control: CGPoint(x: 392, y: 268))
tail.closeSubpath()
ctx.saveGState()
ctx.addPath(tail)
ctx.clip()
ctx.drawLinearGradient(g, start: CGPoint(x: 260, y: 350), end: CGPoint(x: 470, y: 214), options: [])
ctx.restoreGState()

// Node chain inside the bubble (dark for contrast)
let dots = [CGPoint(x: 372, y: 544), CGPoint(x: 512, y: 544), CGPoint(x: 652, y: 544)]
ctx.setStrokeColor(color(0.031, 0.078, 0.110, 0.92))
ctx.setLineWidth(16)
ctx.move(to: dots[0])
ctx.addLine(to: dots[2])
ctx.strokePath()

for (i, p) in dots.enumerated() {
    let r: CGFloat = i == 1 ? 52 : 40
    ctx.setFillColor(color(0.031, 0.078, 0.110, 0.95))
    ctx.fillEllipse(in: CGRect(x: p.x - r, y: p.y - r, width: r * 2, height: r * 2))
}
// Small lock on the middle node
ctx.setFillColor(color(0.976, 0.722, 0.420))
ctx.fillEllipse(in: CGRect(x: 512 - 16, y: 544 - 16, width: 32, height: 32))

// Thin outer stroke
ctx.addPath(bg)
ctx.setStrokeColor(color(0.216, 0.878, 0.784, 0.30))
ctx.setLineWidth(5)
ctx.strokePath()

guard let image = ctx.makeImage() else { exit(1) }
let rep = NSBitmapImageRep(cgImage: image)
guard let data = rep.representation(using: .png, properties: [:]) else { exit(1) }
try data.write(to: URL(fileURLWithPath: outPath))
print("icon written: \(outPath)")
