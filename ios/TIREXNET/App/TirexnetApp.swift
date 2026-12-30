import SwiftUI

@main
struct TirexnetApp: App {
    @StateObject private var store = Store()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(store)
                .environment(\.palette, Palette(dark: store.dark))
                .preferredColorScheme(store.dark ? .dark : .light)
        }
    }
}
