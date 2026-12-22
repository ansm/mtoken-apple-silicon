import AppKit
import CoreGraphics

let root = CommandLine.arguments[1]
let fm = FileManager.default
try fm.createDirectory(atPath: root, withIntermediateDirectories: true)
for base in [16,32,128,256,512] {
    for scale in [1,2] {
        let size = base * scale
        let rep = NSBitmapImageRep(bitmapDataPlanes:nil, pixelsWide:size,pixelsHigh:size,
                                   bitsPerSample:8,samplesPerPixel:4,hasAlpha:true,isPlanar:false,
                                   colorSpaceName:.deviceRGB,bytesPerRow:0,bitsPerPixel:0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep:rep)
        let ctx = NSGraphicsContext.current!.cgContext
        ctx.scaleBy(x:CGFloat(size)/1024,y:CGFloat(size)/1024)
        let rect = CGRect(x:64,y:64,width:896,height:896)
        let path = CGPath(roundedRect:rect,cornerWidth:190,cornerHeight:190,transform:nil)
        ctx.addPath(path);ctx.clip()
        let colors = [NSColor(calibratedRed:0.10,green:0.19,blue:0.35,alpha:1).cgColor,
                      NSColor(calibratedRed:0.39,green:0.30,blue:0.74,alpha:1).cgColor]
        let gradient = CGGradient(colorsSpace:CGColorSpaceCreateDeviceRGB(),colors:colors as CFArray,locations:[0,1])!
        ctx.drawLinearGradient(gradient,start:CGPoint(x:64,y:64),end:CGPoint(x:960,y:960),options:[])
        ctx.setStrokeColor(NSColor.white.cgColor);ctx.setLineWidth(70);ctx.setLineCap(.round);ctx.setLineJoin(.round)
        ctx.strokeEllipse(in:CGRect(x:235,y:420,width:250,height:250))
        ctx.move(to:CGPoint(x:485,y:545));ctx.addLine(to:CGPoint(x:790,y:545))
        ctx.addLine(to:CGPoint(x:790,y:430));ctx.move(to:CGPoint(x:670,y:545));ctx.addLine(to:CGPoint(x:670,y:475));ctx.strokePath()
        NSGraphicsContext.restoreGraphicsState()
        let suffix = scale == 2 ? "@2x" : ""
        try rep.representation(using:.png,properties:[:])!.write(to:URL(fileURLWithPath:"\(root)/icon_\(base)x\(base)\(suffix).png"))
    }
}
