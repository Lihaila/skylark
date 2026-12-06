import SwiftUI

struct HomeView: View {
    @EnvironmentObject var store: Store
    @EnvironmentObject var vpn: VPNController
    @EnvironmentObject var toast: Toast
    var openServers: () -> Void
    @State private var scanning = false
    @State private var showingVPNDisclosure = false
    @AppStorage("vpnDisclosureAccepted") private var vpnDisclosureAccepted = false

    #if os(macOS)
    private let sectionSpacing: CGFloat = 14
    private let outerRingSize: CGFloat = 160
    private let innerButtonSize: CGFloat = 122
    private let powerIconSize: CGFloat = 48
    #else
    private let sectionSpacing: CGFloat = 20
    private let outerRingSize: CGFloat = 196
    private let innerButtonSize: CGFloat = 148
    private let powerIconSize: CGFloat = 58
    #endif

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: sectionSpacing) {
                    brandHeader
                    if store.state.nodes.isEmpty {
                        welcome
                    } else {
                        VStack(spacing: 12) {
                            connectButton
                            statusText
                        }
                        .padding(.vertical, 2)
                        serverCard
                        modeCard
                        #if os(macOS)
                        if vpn.isOn, let port = store.state.settings.effectiveLocalProxyPort {
                            localProxyCard(port: port)
                        }
                        #endif
                        if vpn.isOn { trafficRow }
                    }
                }
                .padding(.horizontal, 20)
                .padding(.top, 10)
                .padding(.bottom, 20)
                .frame(maxWidth: 520)
                .frame(maxWidth: .infinity)
            }
            .background(Color.groupedBackground)
            #if os(iOS)
            .toolbar(.hidden, for: .navigationBar)
            #endif
        }
        #if os(iOS)
        .sheet(isPresented: $scanning) { QRScannerSheet() }
        #endif
        .alert("VPN Configuration & Privacy", isPresented: $showingVPNDisclosure) {
            Button("Cancel", role: .cancel) {}
            Button("Continue") {
                vpnDisclosureAccepted = true
                vpn.toggle()
            }
        } message: {
            Text("Skylark uses Apple's VPN framework to establish an encrypted tunnel to the server you configure. Skylark collects no personal data, browsing history, or traffic logs — your servers and settings stay on your device.")
        }
        .onChange(of: vpn.error) { err in if let err { toast.show(String(localized: "Error: \(err)", bundle: .app)) } }
    }

    private var brandHeader: some View {
        HStack(spacing: 12) {
            Image("SkylarkLogo")
                .resizable()
                .scaledToFit()
                .frame(width: 38, height: 38)
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                .shadow(color: Color.brand.opacity(0.2), radius: 6, y: 2)
            VStack(alignment: .leading, spacing: 2) {
                Text("Skylark")
                    .font(.title3.weight(.bold))
                Text("Encrypted VPN Client")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if vpn.isOn {
                HStack(spacing: 6) {
                    Circle().fill(.green).frame(width: 7, height: 7)
                    Text("Connected")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .cardSurface(radius: 999)
            }
        }
    }

    private var welcome: some View {
        VStack(spacing: 16) {
            Image("SkylarkLogo")
                .resizable()
                .scaledToFit()
                .frame(width: 96, height: 96)
                .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
                .shadow(color: Color.brand.opacity(0.24), radius: 16, y: 6)
                .padding(.top, 28)
            Text("Add a VPN server to get started").font(.title2.weight(.semibold)).multilineTextAlignment(.center)
            Text("Skylark creates an encrypted VPN tunnel to your own server. Copy a server link (ss://, vmess://, vless://, trojan://, hy2://…) or a subscription URL, then tap Paste.")
                .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
            Button { ImportActions.paste() } label: {
                Label("Paste from clipboard", systemImage: "doc.on.clipboard").frame(maxWidth: .infinity).frame(height: 44)
            }.buttonStyle(.borderedProminent)
            #if os(iOS)
            Button { scanning = true } label: {
                Label("Scan QR code", systemImage: "qrcode.viewfinder").frame(maxWidth: .infinity).frame(height: 44)
            }.buttonStyle(.bordered)
            #endif
        }
    }

    private var connectButton: some View {
        let on = vpn.isOn
        return Button {
            if !on && vpn.status != .connecting && !vpn.hasProfile && !vpnDisclosureAccepted {
                showingVPNDisclosure = true
            } else {
                vpn.toggle()
            }
        } label: {
            ZStack {
                Circle()
                    .fill((on ? Color.brand : Color.gray).opacity(0.14))
                    .frame(width: outerRingSize, height: outerRingSize)
                Circle()
                    .fill(on ? Color.brand : Color.gray.opacity(0.55))
                    .frame(width: innerButtonSize, height: innerButtonSize)
                    .shadow(color: (on ? Color.brand : .clear).opacity(0.35), radius: 14, y: 4)
                Image(systemName: "power")
                    .font(.system(size: powerIconSize, weight: .semibold))
                    .foregroundStyle(.white)
            }
            .scaleEffect(vpn.isBusy ? 1.05 : 1)
            .animation(vpn.isBusy ? .easeInOut(duration: 0.7).repeatForever(autoreverses: true) : .default, value: vpn.isBusy)
        }
        .buttonStyle(.plain)
        .disabled(vpn.isBusy)
        .accessibilityLabel(on ? Text("Disconnect") : Text("Connect"))
    }

    @ViewBuilder private var statusText: some View {
        VStack(spacing: 3) {
            switch vpn.status {
            case .connected: Text("VPN Connected").font(.headline)
            case .connecting, .reasserting: Text("Connecting VPN…").font(.headline)
            case .disconnecting: Text("Disconnecting VPN…").font(.headline)
            default: Text("Tap to connect VPN").font(.headline)
            }
            if vpn.isOn, let since = vpn.connectedDate {
                TimelineView(.periodic(from: .now, by: 1)) { ctx in
                    let s = max(0, Int(ctx.date.timeIntervalSince(since)))
                    Text(String(format: "%02d:%02d:%02d", s / 3600, s / 60 % 60, s % 60))
                        .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
                }
            }
        }
    }

    private var serverCard: some View {
        Button(action: openServers) {
            HStack(spacing: 12) {
                Image(systemName: "server.rack")
                    .font(.title3)
                    .foregroundStyle(Color.brand)
                    .frame(width: 32, height: 32)
                    .background(Color.brand.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                VStack(alignment: .leading, spacing: 2) {
                    Text("Server").font(.caption).foregroundStyle(.secondary)
                    Text(store.state.selected?.name ?? String(localized: "No server yet", bundle: .app)).font(.headline).lineLimit(1)
                    if let n = store.state.selected {
                        Text("\(typeLabel(n.type)) · \(n.server)").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                Spacer()
                Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(.tertiary)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .cardSurface()
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var modeCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Mode").font(.caption).foregroundStyle(.secondary)
            Picker("Mode", selection: Binding(get: { store.state.mode }, set: { store.setMode($0); vpn.reload() })) {
                Text("Smart").tag(Mode.rule)
                Text("Global").tag(Mode.global)
                Text("Direct").tag(Mode.direct)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(maxWidth: .infinity)
            Group {
                switch store.state.mode {
                case .rule:
                    let home = Country.normalized(store.state.settings.homeCountry)
                    if home.isEmpty {
                        Text("Custom rules apply, everything else uses the VPN. Choose a direct country in Rules if needed.")
                    } else {
                        Text("Sites in \(Country.displayName(home)) connect directly, everything else uses the VPN.")
                    }
                case .global: Text("Everything goes through the VPN.")
                case .direct: Text("Nothing goes through the VPN.")
                }
            }
            .font(.caption).foregroundStyle(.secondary)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .cardSurface()
    }

    #if os(macOS)
    private func localProxyCard(port: Int) -> some View {
        HStack(spacing: 12) {
            Image(systemName: "terminal")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(Color.brand)
                .frame(width: 30, height: 30)
                .background(Color.brand.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            VStack(alignment: .leading, spacing: 2) {
                Text("Local Proxy").font(.caption).foregroundStyle(.secondary)
                HStack(spacing: 6) {
                    Text("127.0.0.1:\(port)").font(.subheadline.weight(.medium).monospacedDigit())
                    if store.state.settings.systemProxy {
                        Text("System")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(Color.brand)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.brand.opacity(0.12), in: Capsule())
                    }
                }
            }
            Spacer()
            Button {
                if let cmd = store.state.settings.terminalProxyCommand {
                    copyToClipboard(cmd)
                    toast.show(String(localized: "Proxy command copied", bundle: .app))
                }
            } label: {
                Label("Copy CLI", systemImage: "doc.on.doc")
                    .font(.caption.weight(.medium))
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .cardSurface()
    }
    #endif

    private var trafficRow: some View {
        HStack(spacing: 12) {
            trafficCard("arrow.up", String(localized: "Upload", bundle: .app), vpn.traffic.up, vpn.traffic.upTotal)
            trafficCard("arrow.down", String(localized: "Download", bundle: .app), vpn.traffic.down, vpn.traffic.downTotal)
        }
    }

    private func trafficCard(_ icon: String, _ label: String, _ speed: Int64, _ total: Int64) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(label, systemImage: icon).font(.caption).foregroundStyle(.secondary)
            Text("\(formatBytes(speed))/s").font(.headline.monospacedDigit())
            Text(formatBytes(total)).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .cardSurface()
    }
}
