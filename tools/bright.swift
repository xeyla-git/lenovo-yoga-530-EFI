import Foundation
import CoreGraphics
let h = dlopen("/System/Library/PrivateFrameworks/DisplayServices.framework/DisplayServices", RTLD_NOW)
typealias Get = @convention(c) (UInt32, UnsafeMutablePointer<Float>) -> Int32
typealias Set = @convention(c) (UInt32, Float) -> Int32
let get = unsafeBitCast(dlsym(h, "DisplayServicesGetBrightness"), to: Get.self)
let set = unsafeBitCast(dlsym(h, "DisplayServicesSetBrightness"), to: Set.self)
let d = CGMainDisplayID()
var v: Float = 0
_ = get(d, &v); print("before", v)
if CommandLine.arguments.count > 1, let f = Float(CommandLine.arguments[1]) { print("set rc", set(d, f)); _ = get(d, &v); print("after", v) }
