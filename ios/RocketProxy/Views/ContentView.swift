import SwiftUI

struct ContentView: View {
    @EnvironmentObject var manager: ProxyManager

    var body: some View {
        ZStack(alignment: .bottom) {
            TabView {
                HomeView()
                    .tabItem {
                        Label("首页", systemImage: "bolt.shield.fill")
                    }

                TrafficView()
                    .tabItem {
                        Label("抓包", systemImage: "waveform.path.ecg")
                    }

                RulesView()
                    .tabItem {
                        Label("重写", systemImage: "arrow.triangle.2.circlepath")
                    }

                ScriptsView()
                    .tabItem {
                        Label("脚本", systemImage: "curlybraces")
                    }

                MitMSetupView()
                    .tabItem {
                        Label("MitM", systemImage: "lock.shield")
                    }
            }

            if let toast = manager.toastMessage {
                Text(toast)
                    .font(.footnote.weight(.medium))
                    .foregroundColor(.white)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(Color.black.opacity(0.85))
                    .clipShape(Capsule())
                    .padding(.bottom, 64)
                    .transition(.opacity)
            }
        }
        .animation(.easeInOut(duration: 0.2), value: manager.toastMessage)
    }
}
