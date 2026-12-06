import SwiftUI
#if os(macOS)
import AppKit
#endif

@main
struct SkylarkApp: App {
    #if os(macOS)
    @NSApplicationDelegateAdaptor(MacAppDelegate.self) private var appDelegate
    #endif
    @StateObject private var store = Store.shared
    @StateObject private var vpn = VPNController.shared
    @StateObject private var toast = Toast.shared
    @StateObject private var language = LanguageSettings.shared

    var body: some Scene {
        #if os(macOS)
        Window("Skylark", id: "main") {
            MacMainWindowContent()
                .environmentObject(store)
                .environmentObject(vpn)
                .environmentObject(toast)
                .environmentObject(language)
                .environment(\.locale, language.locale)
                .id(language.current)
                .frame(minWidth: 440, idealWidth: 480, minHeight: 600, idealHeight: 680)
                .onOpenURL { url in Task { toast.show(await Importer.importText(url.absoluteString).message) } }
        }
        .defaultSize(width: 480, height: 680)
        .windowResizability(.contentMinSize)

        MenuBarExtra {
            MacMenuBarView()
                .environmentObject(store)
                .environmentObject(vpn)
                .environmentObject(toast)
                .environmentObject(language)
                .environment(\.locale, language.locale)
        } label: {
            Image(systemName: vpn.isOn ? "bird.fill" : "bird")
                .accessibilityLabel("Skylark")
        }
        #else
        WindowGroup {
            RootView()
                .environmentObject(store)
                .environmentObject(vpn)
                .environmentObject(toast)
                .environmentObject(language)
                // In-app language: SwiftUI text follows this locale; rebuilding refreshes everything at once.
                .environment(\.locale, language.locale)
                .id(language.current)
                // Share links (ss://, vless://…) tapped in a browser or chat open here.
                .onOpenURL { url in Task { toast.show(await Importer.importText(url.absoluteString).message) } }
        }
        #endif
    }
}

#if os(macOS)
@MainActor
final class MacAppDelegate: NSObject, NSApplicationDelegate {
    static var reopenWindow: (() -> Void)?
    private var closeObserver: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        closeObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification, object: nil, queue: .main
        ) { note in
            guard let closing = note.object as? NSWindow, closing.canBecomeMain else { return }
            DispatchQueue.main.async {
                let hasMainWindow = NSApp.windows.contains { $0.isVisible && $0.canBecomeMain }
                if !hasMainWindow {
                    NSApp.setActivationPolicy(.accessory)
                }
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // Keep Skylark running in the menu bar when the user closes the window.
        false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        NSApp.setActivationPolicy(.regular)
        if !flag {
            Self.reopenWindow?()
        }
        sender.activate(ignoringOtherApps: true)
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        VPNController.shared.stop()
    }
}

private struct MacMainWindowContent: View {
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        RootView()
            .onAppear {
                NSApp.setActivationPolicy(.regular)
                MacAppDelegate.reopenWindow = { openWindow(id: "main") }
            }
    }
}

private struct MacMenuBarView: View {
    @EnvironmentObject var store: Store
    @EnvironmentObject var vpn: VPNController
    @EnvironmentObject var toast: Toast
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        if vpn.isOn {
            Text(store.state.selected.map { String(localized: "VPN Connected · \($0.name)", bundle: .app) } ?? String(localized: "VPN Connected", bundle: .app))
            Text("↑ \(formatBytes(vpn.traffic.up))/s   ↓ \(formatBytes(vpn.traffic.down))/s")
            if let port = store.state.settings.effectiveLocalProxyPort {
                Text("127.0.0.1:\(port)")
            }
        } else {
            Text(vpn.isBusy ? String(localized: "Connecting VPN…", bundle: .app) : String(localized: "Disconnected", bundle: .app))
        }

        Divider()

        Button(vpn.isOn || vpn.status == .connecting ? String(localized: "Disconnect", bundle: .app) : String(localized: "Connect", bundle: .app)) {
            vpn.toggle()
        }
        .disabled(vpn.isBusy || (!vpn.isOn && store.state.selected == nil))

        if let cmd = store.state.settings.terminalProxyCommand {
            Button(String(localized: "Copy Proxy Command", bundle: .app)) {
                copyToClipboard(cmd)
                toast.show(String(localized: "Proxy command copied", bundle: .app))
            }
        }

        Menu(String(localized: "Mode", bundle: .app)) {
            modeItem(.rule, String(localized: "Smart", bundle: .app))
            modeItem(.global, String(localized: "Global", bundle: .app))
            modeItem(.direct, String(localized: "Direct", bundle: .app))
        }

        if !store.state.nodes.isEmpty {
            Menu(String(localized: "Switch Server", bundle: .app)) {
                ForEach(store.state.nodes) { n in
                    Button {
                        store.select(n.id)
                        vpn.reload()
                    } label: {
                        if n.id == store.state.selected?.id {
                            Label(n.name, systemImage: "checkmark")
                        } else {
                            Text(n.name)
                        }
                    }
                }
            }
        }

        Divider()

        Button(String(localized: "Open Skylark", bundle: .app)) {
            NSApp.setActivationPolicy(.regular)
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        .keyboardShortcut("o")

        Button(String(localized: "Quit Skylark", bundle: .app)) {
            quitMacApp()
        }
        .keyboardShortcut("q")
    }

    private func modeItem(_ mode: Mode, _ label: String) -> some View {
        Button {
            store.setMode(mode)
            vpn.reload()
        } label: {
            if store.state.mode == mode {
                Label(label, systemImage: "checkmark")
            } else {
                Text(label)
            }
        }
    }
}

@MainActor
func quitMacApp() {
    VPNController.shared.stop()
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
        NSApp.terminate(nil)
    }
}
#endif

enum Tab: String, Hashable { case home, servers, rules, settings }

struct RootView: View {
    @EnvironmentObject var toast: Toast
    // SceneStorage survives the rebuild that a language change triggers, so the user stays on Settings.
    @SceneStorage("tab") private var tab: Tab = .home

    var body: some View {
        TabView(selection: $tab) {
            HomeView(openServers: { tab = .servers })
                .tabItem { Label("Home", systemImage: "house.fill") }.tag(Tab.home)
            ServersView()
                .tabItem { Label("Servers", systemImage: "server.rack") }.tag(Tab.servers)
            RulesView()
                .tabItem { Label("Rules", systemImage: "list.bullet.rectangle") }.tag(Tab.rules)
            SettingsView()
                .tabItem { Label("Settings", systemImage: "gearshape.fill") }.tag(Tab.settings)
        }
        .tint(.brand)
        .overlay(alignment: .bottom) {
            if let msg = toast.message {
                Text(msg)
                    .font(.subheadline)
                    .foregroundStyle(.white)
                    .padding(.horizontal, 16).padding(.vertical, 12)
                    .background(.black.opacity(0.85), in: RoundedRectangle(cornerRadius: 12))
                    .padding(.horizontal, 24).padding(.bottom, 64)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.easeInOut(duration: 0.25), value: toast.message)
        #if DEBUG
        // Store screenshots: `-SkylarkTab rules` opens that tab (the simulator can't be tapped from scripts).
        .task {
            if let raw = UserDefaults.standard.string(forKey: "SkylarkTab"), let t = Tab(rawValue: raw) {
                try? await Task.sleep(nanoseconds: 100_000_000)
                tab = t
            }
        }
        #endif
    }
}

/// Short bottom message, like an Android snackbar.
@MainActor
final class Toast: ObservableObject {
    static let shared = Toast()
    @Published var message: String?
    private var task: Task<Void, Never>?

    func show(_ text: String) {
        message = text
        task?.cancel()
        task = Task { try? await Task.sleep(nanoseconds: 3_000_000_000); if !Task.isCancelled { message = nil } }
    }
}

extension Color {
    static let brand = Color(red: 0x3B / 255, green: 0x5B / 255, blue: 0xFD / 255)
    #if os(macOS)
    static let groupedBackground = Color(nsColor: .windowBackgroundColor)
    static let card = Color(nsColor: .controlBackgroundColor)
    static let cardBorder = Color.primary.opacity(0.08)
    #else
    static let groupedBackground = Color(uiColor: .systemGroupedBackground)
    static let card = Color(uiColor: .secondarySystemGroupedBackground)
    static let cardBorder = Color.primary.opacity(0.06)
    #endif
}

extension View {
    func cardSurface(radius: CGFloat = 14) -> some View {
        #if os(macOS)
        self
            .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: radius, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: radius, style: .continuous).strokeBorder(Color.cardBorder, lineWidth: 1))
        #else
        self
            .background(Color.card, in: RoundedRectangle(cornerRadius: radius, style: .continuous))
        #endif
    }

    @ViewBuilder func disableAutoInput() -> some View {
        #if os(iOS)
        self.textInputAutocapitalization(.never).autocorrectionDisabled()
        #else
        self.autocorrectionDisabled()
        #endif
    }

    @ViewBuilder func urlKeyboard() -> some View {
        #if os(iOS)
        self.keyboardType(.URL)
        #else
        self
        #endif
    }

    @ViewBuilder func numberKeyboard() -> some View {
        #if os(iOS)
        self.keyboardType(.numberPad)
        #else
        self
        #endif
    }

    @ViewBuilder func inlineNavigationTitle() -> some View {
        #if os(iOS)
        self.navigationBarTitleDisplayMode(.inline)
        #else
        self
        #endif
    }

    @ViewBuilder func macSheetFrame(minWidth: CGFloat = 400, minHeight: CGFloat = 240) -> some View {
        #if os(macOS)
        self.frame(minWidth: minWidth, minHeight: minHeight)
        #else
        self
        #endif
    }
}

func typeLabel(_ type: String) -> String {
    switch type {
    case "shadowsocks": "Shadowsocks"
    case "vmess": "VMess"
    case "vless": "VLESS"
    case "trojan": "Trojan"
    case "hysteria2": "Hysteria2"
    case "tuic": "TUIC"
    case "anytls": "AnyTLS"
    case "socks": "SOCKS5"
    case "http": "HTTP"
    default: type
    }
}

func formatBytes(_ b: Int64) -> String {
    switch b {
    case ..<1024: "\(b) B"
    case ..<(1024 * 1024): String(format: "%.1f KB", Double(b) / 1024)
    case ..<(1024 * 1024 * 1024): String(format: "%.1f MB", Double(b) / 1_048_576)
    default: String(format: "%.2f GB", Double(b) / 1_073_741_824)
    }
}

func copyToClipboard(_ text: String) {
    #if os(macOS)
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
    #else
    UIPasteboard.general.string = text
    #endif
}

/// Paste and scan, used on Home (empty state) and on Servers.
@MainActor
enum ImportActions {
    static func paste() {
        #if os(macOS)
        let text = NSPasteboard.general.string(forType: .string)
        #else
        let text = UIPasteboard.general.string
        #endif
        Task { Toast.shared.show(await Importer.importText(text).message) }
    }
}
