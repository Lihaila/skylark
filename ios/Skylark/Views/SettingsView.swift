import Libbox
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var store: Store
    @EnvironmentObject var vpn: VPNController
    @EnvironmentObject var toast: Toast
    @EnvironmentObject var language: LanguageSettings
    @State private var remoteDns = ""
    @State private var directDns = ""
    @State private var proxyPort = ""
    @Environment(\.openURL) var openURL

    private let sourceURL = URL(string: "https://github.com/Lihaila/skylark")!

    var body: some View {
        NavigationStack {
            Form {
                #if os(macOS)
                Section {
                    LabeledContent("Local Proxy Port (HTTP/SOCKS5)") {
                        TextField("", text: $proxyPort, prompt: Text("7890"))
                            .labelsHidden()
                            .multilineTextAlignment(.trailing)
                            .frame(width: 90)
                            .numberKeyboard().disableAutoInput()
                            .onSubmit { saveProxyPort() }
                    }
                    Toggle(isOn: Binding(
                        get: { store.state.settings.systemProxy },
                        set: { v in store.update { $0.settings.systemProxy = v }; vpn.reload() }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("System Proxy")
                            Text("Automatically set macOS HTTP/HTTPS proxy while connected").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .disabled(store.state.settings.effectiveLocalProxyPort == nil)
                    if let cmd = store.state.settings.terminalProxyCommand {
                        Button {
                            copyToClipboard(cmd)
                            toast.show(String(localized: "Proxy command copied", bundle: .app))
                        } label: {
                            HStack {
                                Label("Copy Proxy Command", systemImage: "terminal")
                                Spacer()
                                Text("127.0.0.1:\(store.state.settings.localProxyPort)")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .buttonStyle(.plain)
                    }
                } header: { Text("Local Proxy") } footer: {
                    Text("Provides a local HTTP/SOCKS5 proxy for terminal tools and CLI apps. Set to 0 to disable.")
                }
                #endif

                Section {
                    LabeledContent("VPN DNS (DoH server)") {
                        TextField("", text: $remoteDns, prompt: Text("1.1.1.1"))
                            .labelsHidden()
                            .multilineTextAlignment(.trailing)
                            .urlKeyboard().disableAutoInput()
                            .onSubmit { saveDns() }
                    }
                    LabeledContent("Direct DNS") {
                        TextField("", text: $directDns, prompt: Text(Settings.defaultDirectDns(for: store.state.settings.homeCountry)))
                            .labelsHidden()
                            .multilineTextAlignment(.trailing)
                            .urlKeyboard().disableAutoInput()
                            .onSubmit { saveDns() }
                    }
                    Toggle(isOn: Binding(get: { store.state.settings.ipv6 }, set: { v in store.update { $0.settings.ipv6 = v }; vpn.reload() })) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("IPv6")
                            Text("Turn on only if your network and server support IPv6").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                } header: { Text("DNS") } footer: { Text("Changes apply immediately while connected.") }

                Section("Language") {
                    #if os(macOS)
                    Picker("Language", selection: $language.current) {
                        ForEach(AppLanguage.allCases) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.menu)
                    #else
                    Picker("Language", selection: $language.current) {
                        ForEach(AppLanguage.allCases) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.inline)
                    .labelsHidden()
                    #endif
                }

                Section("About") {
                    LabeledContent("Version", value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "")
                    LabeledContent("Core", value: "sing-box \(LibboxVersion())")
                    Link(destination: sourceURL) {
                        LabeledContent("Source code", value: "github.com/Lihaila/skylark")
                    }
                    Text("Free software under the GNU GPLv3. Includes sing-box.").font(.footnote).foregroundStyle(.secondary)
                }

                #if os(macOS)
                Section {
                    Button(role: .destructive) {
                        quitMacApp()
                    } label: {
                        Text("Quit Skylark")
                            .foregroundStyle(.red)
                            .frame(maxWidth: .infinity, alignment: .center)
                    }
                    .buttonStyle(.plain)
                } footer: {
                    Text("Closing the window keeps Skylark running in the menu bar.")
                }
                #endif
            }
            .formStyle(.grouped)
            .navigationTitle("Settings")
            .onAppear {
                remoteDns = store.state.settings.remoteDns
                directDns = store.state.settings.effectiveDirectDns
                proxyPort = "\(store.state.settings.localProxyPort)"
            }
            .onChange(of: store.state.settings.directDns) { newValue in
                directDns = newValue
            }
            .onDisappear {
                saveDns()
                #if os(macOS)
                saveProxyPort()
                #endif
            }
        }
    }

    private func saveDns() {
        let r = remoteDns.trimmingCharacters(in: .whitespaces), d = directDns.trimmingCharacters(in: .whitespaces)
        guard !r.isEmpty, !d.isEmpty, r != store.state.settings.remoteDns || d != store.state.settings.directDns else { return }
        store.update { s in
            s.settings.remoteDns = r
            if d != s.settings.directDns {
                s.settings.directDns = d
                s.settings.directDnsCustomized = (d != Settings.defaultDirectDns(for: s.settings.homeCountry))
            }
        }
        vpn.reload()
    }

    #if os(macOS)
    private func saveProxyPort() {
        let trimmed = proxyPort.trimmingCharacters(in: .whitespaces)
        let parsed = trimmed.isEmpty ? 0 : (Int(trimmed) ?? store.state.settings.localProxyPort)
        let clamped = (0...65535).contains(parsed) ? parsed : store.state.settings.localProxyPort
        proxyPort = "\(clamped)"
        guard clamped != store.state.settings.localProxyPort else { return }
        store.update { $0.settings.localProxyPort = clamped }
        vpn.reload()
    }
    #endif
}
