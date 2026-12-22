import Foundation
import Combine

@MainActor
final class TunnelViewModel: ObservableObject {
    @Published private(set) var state: TunnelUiState = TunnelUiState()
    private let controller = NETunnelController.shared
    private var cancellable: AnyCancellable?

    init() {
        cancellable = controller.$state
            .receive(on: DispatchQueue.main)
            .sink { [weak self] next in self?.state = next }
    }

    func importProfile(_ link: String) {
        controller.importProfile(link: link)
    }

    func connect() {
        Task { await controller.connect() }
    }

    func disconnect() {
        controller.disconnect()
    }
}