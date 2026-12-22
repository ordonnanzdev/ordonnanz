// main.swift — Network Extension system extension entry point.
// Starts NetworkExtension provider machinery and keeps the extension process alive.

import Foundation
import NetworkExtension

NEProvider.startSystemExtensionMode()
RunLoop.main.run()
