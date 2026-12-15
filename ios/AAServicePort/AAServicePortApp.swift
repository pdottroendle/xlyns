import SwiftUI
import UIKit

@main
struct AAServicePortApp: App {
    @StateObject private var vm = AppViewModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView(vm: vm)
                .onAppear {
                    if vm.httpPort == 0 && vm.serverError == nil {
                        vm.startServices()
                    }
                }
                .onChange(of: scenePhase) { newPhase in
                    if newPhase == .active {
                        vm.engine.handleAppBecameActive()
                        UIApplication.shared.isIdleTimerDisabled = vm.keepAwake
                    }
                }
        }
    }
}
