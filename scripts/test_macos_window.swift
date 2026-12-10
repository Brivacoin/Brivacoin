// Verify the packaged executable owns a visible, normal-sized desktop window.
// Quartz exposes bounds and owner PID without UI scripting or screen capture.
import Foundation
import CoreGraphics

guard CommandLine.arguments.count == 2, let pid = Int32(CommandLine.arguments[1]) else {
    exit(2)
}
let deadline = Date().addingTimeInterval(30)
while Date() < deadline {
    let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements],
                                             kCGNullWindowID) as? [[String: Any]] ?? []
    for window in windows {
        guard let owner = window[kCGWindowOwnerPID as String] as? Int32, owner == pid,
              let layer = window[kCGWindowLayer as String] as? Int, layer == 0,
              let bounds = window[kCGWindowBounds as String] as? [String: NSNumber],
              let width = bounds["Width"], let height = bounds["Height"],
              width.doubleValue >= 800, height.doubleValue >= 500 else { continue }
        print("Verified visible desktop window owned by the packaged Brivacoin process.")
        exit(0)
    }
    Thread.sleep(forTimeInterval: 0.3)
}
FileHandle.standardError.write(Data("No visible Brivacoin window appeared.\n".utf8))
exit(1)
