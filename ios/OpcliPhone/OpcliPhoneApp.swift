import SwiftUI

@main
struct OpcliPhoneApp: App {
    @State private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            Group {
                if model.paired {
                    RequestsView()
                } else {
                    PairView()
                }
            }
            .environment(model)
            .alert("Error", isPresented: Binding(
                get: { model.lastError != nil },
                set: { if !$0 { model.lastError = nil } }
            )) {
                Button("OK") { model.lastError = nil }
            } message: {
                Text(model.lastError ?? "")
            }
        }
        .onChange(of: scenePhase) { _, phase in
            switch phase {
            case .active:
                model.start()
                Task { await model.updateSnapshot() }
            case .background:
                model.stop()
            default:
                break
            }
        }
    }
}
