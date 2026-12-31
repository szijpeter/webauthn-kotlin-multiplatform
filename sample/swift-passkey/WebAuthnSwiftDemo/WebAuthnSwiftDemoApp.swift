import SwiftUI
import UIKit

@main
struct WebAuthnSwiftDemoApp: App {
    var body: some Scene {
        WindowGroup {
            #if DEBUG
            if let scenario = SampleGallery.launchScenario {
                SampleGallery(scenario: scenario)
            } else {
                LiveDemoRoot()
            }
            #else
            LiveDemoRoot()
            #endif
        }
    }
}

private struct LiveDemoRoot: View {
    @StateObject private var viewModel: DemoViewModel

    @MainActor
    init() {
        let config = DemoConfiguration.load()
        let passkeys = LivePasskeyService {
            UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .filter { $0.activationState == .foregroundActive }
                .flatMap(\.windows)
                .first(where: \.isKeyWindow)
        }
        _viewModel = StateObject(
            wrappedValue: DemoViewModel(
                config: config,
                passkeys: passkeys,
                backend: URLSessionPasskeyBackend(endpoint: config.endpoint)
            )
        )
    }

    var body: some View {
        RootView(viewModel: viewModel)
            .onAppear {
                if UIApplication.shared.applicationState == .background {
                    viewModel.backgrounded()
                } else {
                    viewModel.foregrounded()
                }
            }
            .onDisappear { viewModel.backgrounded() }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in
                viewModel.foregrounded()
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification)) { _ in
                viewModel.backgrounded()
            }
    }
}
