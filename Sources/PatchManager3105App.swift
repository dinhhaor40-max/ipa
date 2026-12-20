import SwiftUI

@main
struct PatchManager3105App: App {
    @StateObject private var store = PatchLibraryStore()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(store)
                .preferredColorScheme(.dark)
                .onOpenURL { url in
                    store.importFile(from: url)
                }
                .onAppear {
                    store.reload()
                }
        }
    }
}
