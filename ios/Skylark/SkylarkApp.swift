import SwiftUI
#if os(macOS)
import AppKit
import Combine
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
    private var statusBar: MacStatusBarController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusBar = MacStatusBarController()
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

/// Native AppKit status bar icon and menu.
/// - Left-click opens/focuses the main window.
/// - Right-click (or Control+click) opens the tray menu.
/// Using NSMenu directly instead of SwiftUI MenuBarExtra avoids SwiftUI rebuilding the menu
/// (and dismissing open Mode / Switch Server submenus) on every 1-second traffic update.
@MainActor
private final class MacStatusBarController: NSObject, NSMenuDelegate {
    private let statusItem: NSStatusItem
    private let mainMenu = NSMenu()
    private weak var trafficItem: NSMenuItem?
    private var isMainMenuOpen = false
    private var openSubmenus = 0
    private var highlightedHasSubmenu = false
    private var cancellables: Set<AnyCancellable> = []

    override init() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        super.init()
        mainMenu.autoenablesItems = false
        mainMenu.delegate = self
        configureButton()
        updateIcon(isOn: VPNController.shared.isOn)

        VPNController.shared.$status
            .sink { [weak self] status in
                self?.updateIcon(isOn: status == .connected)
            }
            .store(in: &cancellables)

        VPNController.shared.$traffic
            .sink { [weak self] traffic in
                self?.updateTrafficTitle(traffic)
            }
            .store(in: &cancellables)
    }

    private func configureButton() {
        guard let button = statusItem.button else { return }
        button.target = self
        button.action = #selector(statusItemClicked(_:))
        button.sendAction(on: [.leftMouseUp, .rightMouseUp])
    }

    @objc private func statusItemClicked(_ sender: NSStatusBarButton) {
        let event = NSApp.currentEvent
        let isSecondary = event?.type == .rightMouseUp
            || (event?.type == .leftMouseUp && event?.modifierFlags.contains(.control) == true)
        if isSecondary {
            statusItem.menu = mainMenu
            sender.action = nil
            sender.performClick(nil)
            if !isMainMenuOpen {
                statusItem.menu = nil
                configureButton()
            }
        } else {
            openMainWindow()
        }
    }

    private func updateIcon(isOn: Bool) {
        let img = NSImage(systemSymbolName: isOn ? "bird.fill" : "bird", accessibilityDescription: "Skylark")
        img?.isTemplate = true
        statusItem.button?.image = img
    }

    private func trafficLine(_ t: Traffic) -> String {
        "↑ \(formatBytes(t.up))/s   ↓ \(formatBytes(t.down))/s"
    }

    private func updateTrafficTitle(_ t: Traffic) {
        // Never mutate the menu while the user is hovering or browsing a submenu (Mode / Switch Server).
        guard isMainMenuOpen, openSubmenus == 0, !highlightedHasSubmenu, let trafficItem else { return }
        let next = trafficLine(t)
        if trafficItem.title != next {
            trafficItem.title = next
        }
    }

    // MARK: - NSMenuDelegate

    func menuWillOpen(_ menu: NSMenu) {
        if menu === mainMenu {
            isMainMenuOpen = true
            openSubmenus = 0
            highlightedHasSubmenu = false
            rebuildMenu()
        } else {
            openSubmenus += 1
        }
    }

    func menuDidClose(_ menu: NSMenu) {
        if menu === mainMenu {
            statusItem.menu = nil
            configureButton()
            isMainMenuOpen = false
            openSubmenus = 0
            highlightedHasSubmenu = false
            trafficItem = nil
        } else {
            openSubmenus = max(0, openSubmenus - 1)
            updateTrafficTitle(VPNController.shared.traffic)
        }
    }

    func menu(_ menu: NSMenu, willHighlight item: NSMenuItem?) {
        guard menu === mainMenu else { return }
        highlightedHasSubmenu = (item?.hasSubmenu == true)
        if !highlightedHasSubmenu {
            updateTrafficTitle(VPNController.shared.traffic)
        }
    }

    // MARK: - Menu construction

    private func rebuildMenu() {
        let store = Store.shared
        let vpn = VPNController.shared

        mainMenu.removeAllItems()
        trafficItem = nil

        if vpn.isOn {
            let statusTitle = store.state.selected.map {
                String(localized: "VPN Connected · \($0.name)", bundle: .app)
            } ?? String(localized: "VPN Connected", bundle: .app)
            mainMenu.addItem(infoItem(statusTitle))

            let traffic = infoItem(trafficLine(vpn.traffic))
            trafficItem = traffic
            mainMenu.addItem(traffic)

            if let port = store.state.settings.effectiveLocalProxyPort {
                mainMenu.addItem(infoItem("127.0.0.1:\(port)"))
            }
        } else {
            let statusTitle = vpn.isBusy
                ? String(localized: "Connecting VPN…", bundle: .app)
                : String(localized: "Disconnected", bundle: .app)
            mainMenu.addItem(infoItem(statusTitle))
        }

        mainMenu.addItem(.separator())

        let toggleTitle = (vpn.isOn || vpn.status == .connecting)
            ? String(localized: "Disconnect", bundle: .app)
            : String(localized: "Connect", bundle: .app)
        let toggle = NSMenuItem(title: toggleTitle, action: #selector(toggleVPN), keyEquivalent: "")
        toggle.target = self
        toggle.isEnabled = !(vpn.isBusy || (!vpn.isOn && store.state.selected == nil))
        mainMenu.addItem(toggle)

        if store.state.settings.terminalProxyCommand != nil {
            let copyItem = NSMenuItem(
                title: String(localized: "Copy Proxy Command", bundle: .app),
                action: #selector(copyProxyCommand),
                keyEquivalent: ""
            )
            copyItem.target = self
            mainMenu.addItem(copyItem)
        }

        let modeParent = NSMenuItem(title: String(localized: "Mode", bundle: .app), action: nil, keyEquivalent: "")
        let modeMenu = NSMenu()
        modeMenu.autoenablesItems = false
        modeMenu.delegate = self
        for (mode, title) in [
            (Mode.rule, String(localized: "Smart", bundle: .app)),
            (Mode.global, String(localized: "Global", bundle: .app)),
            (Mode.direct, String(localized: "Direct", bundle: .app)),
        ] {
            let item = NSMenuItem(title: title, action: #selector(selectMode(_:)), keyEquivalent: "")
            item.target = self
            item.representedObject = mode.rawValue
            item.state = store.state.mode == mode ? .on : .off
            modeMenu.addItem(item)
        }
        modeParent.submenu = modeMenu
        mainMenu.addItem(modeParent)

        if !store.state.nodes.isEmpty {
            let serverParent = NSMenuItem(title: String(localized: "Switch Server", bundle: .app), action: nil, keyEquivalent: "")
            let serverMenu = NSMenu()
            serverMenu.autoenablesItems = false
            serverMenu.delegate = self
            let selectedId = store.state.selected?.id
            for node in store.state.nodes {
                let item = NSMenuItem(title: node.name, action: #selector(selectServer(_:)), keyEquivalent: "")
                item.target = self
                item.representedObject = node.id
                item.state = node.id == selectedId ? .on : .off
                serverMenu.addItem(item)
            }
            serverParent.submenu = serverMenu
            mainMenu.addItem(serverParent)
        }

        mainMenu.addItem(.separator())

        let openItem = NSMenuItem(title: String(localized: "Open Skylark", bundle: .app), action: #selector(openMainWindow), keyEquivalent: "o")
        openItem.target = self
        mainMenu.addItem(openItem)

        let quitItem = NSMenuItem(title: String(localized: "Quit Skylark", bundle: .app), action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        mainMenu.addItem(quitItem)
    }

    private func infoItem(_ title: String) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        return item
    }

    // MARK: - Actions

    @objc private func toggleVPN() {
        VPNController.shared.toggle()
    }

    @objc private func copyProxyCommand() {
        if let cmd = Store.shared.state.settings.terminalProxyCommand {
            copyToClipboard(cmd)
            Toast.shared.show(String(localized: "Proxy command copied", bundle: .app))
        }
    }

    @objc private func selectMode(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String, let mode = Mode(rawValue: raw) else { return }
        Store.shared.setMode(mode)
        VPNController.shared.reload()
    }

    @objc private func selectServer(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String else { return }
        Store.shared.select(id)
        VPNController.shared.reload()
    }

    @objc private func openMainWindow() {
        NSApp.setActivationPolicy(.regular)
        if let existing = NSApp.windows.first(where: { $0.canBecomeMain && ($0.isVisible || $0.isMiniaturized) }) {
            existing.deminiaturize(nil)
            existing.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
        } else {
            MacAppDelegate.reopenWindow?()
            NSApp.activate(ignoringOtherApps: true)
            DispatchQueue.main.async {
                NSApp.windows.first(where: { $0.canBecomeMain })?.makeKeyAndOrderFront(nil)
                NSApp.activate(ignoringOtherApps: true)
            }
        }
    }

    @objc private func quitApp() {
        quitMacApp()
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
    case "skylarp": "Skylarp"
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
