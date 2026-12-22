// Exercise delegate transitions without ever submitting a request to macOS.
import Foundation
import SystemExtensions

var requests: [OSSystemExtensionRequest] = []
let manager = OrdonnanzSystemExtensionManager(preflight: { nil }, submitRequest: { requests.append($0) })
manager.activate()
precondition(manager.snapshot().0 == 1)
let activation = requests[0]
activation.delegate?.requestNeedsUserApproval(activation)
manager.refresh()
precondition(manager.snapshot().0 == 2 && requests.count == 1)
activation.delegate?.request(activation, didFinishWithResult: .completed)
precondition(manager.snapshot().0 == 3)
manager.refresh()
manager.refresh()
precondition(requests.count == 2)
let refresh = requests[1]
manager.deactivate()
refresh.delegate?.request(refresh, didFailWithError: NSError(domain: "test", code: 1))
precondition(manager.snapshot().0 == 5)
let removal = requests[2]
removal.delegate?.request(removal, didFinishWithResult: .completed)
precondition(manager.snapshot().0 == 0)
let unavailable = OrdonnanzSystemExtensionManager(preflight: { "Unavailable" }, submitRequest: { _ in fatalError() })
unavailable.activate()
precondition(unavailable.snapshot().0 == 4)
unavailable.deactivate()
precondition(unavailable.snapshot().0 == 4)
print("Activation checks passed")
manager.activate()
let reboot = requests.last!
reboot.delegate?.request(reboot, didFinishWithResult: .willCompleteAfterReboot)
manager.refresh()
precondition(requests.count == 4 && manager.snapshot().1.contains("Restart"))
print("Restart state preserved")
