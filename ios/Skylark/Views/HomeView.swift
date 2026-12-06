import SwiftUI

struct HomeView: View {
    @EnvironmentObject var store: Store
    @EnvironmentObject var vpn: VPNController
    @EnvironmentObject var toast: Toast
    var openServers: () -> Void
    @State private var scanning = false
    @State private var showingVPNDisclosure = false
    @AppStorage("vpnDisclosureAccepted") private var vpnDisclosureAccepted = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    brandHeader
                    if store.state.nodes.isEmpty {
                        welcome
                    } else {
                        connectButton.padding(.top, 4)
                        statusText
                        serverCard
                        modeCard
                        if vpn.isOn { trafficRow }
                    }
                }
                .padding(.horizontal, 20)
                .padding(.top, 8)
                .padding(.bottom, 24)
                .frame(maxWidth: 560)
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
                .frame(width: 42, height: 42)
                .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                .shadow(color: Color.brand.opacity(0.2), radius: 6, y: 2)
            VStack(alignment: .leading, spacing: 2) {
                Text("Skylark")
                    .font(.title2.weight(.bold))
                Text("Encrypted VPN Client")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.top, 4)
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
                Circle().fill((on ? Color.brand : Color.gray).opacity(0.15)).frame(width: 200, height: 200)
                Circle().fill(on ? Color.brand : Color.gray.opacity(0.7)).frame(width: 150, height: 150)
                Image(systemName: "power").font(.system(size: 60, weight: .semibold)).foregroundStyle(.white)
            }
            .scaleEffect(vpn.isBusy ? 1.06 : 1)
            .animation(vpn.isBusy ? .easeInOut(duration: 0.7).repeatForever(autoreverses: true) : .default, value: vpn.isBusy)
        }
        .buttonStyle(.plain)
        .disabled(vpn.isBusy)
        .accessibilityLabel(on ? Text("Disconnect") : Text("Connect"))
    }

    @ViewBuilder private var statusText: some View {
        VStack(spacing: 4) {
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
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Server").font(.caption).foregroundStyle(.secondary)
                    Text(store.state.selected?.name ?? String(localized: "No server yet", bundle: .app)).font(.headline).lineLimit(1)
                    if let n = store.state.selected { Text(typeLabel(n.type)).font(.caption).foregroundStyle(.secondary) }
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
            }
            .padding(16)
            .background(Color.card, in: RoundedRectangle(cornerRadius: 16))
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
        .padding(16)
        .background(Color.card, in: RoundedRectangle(cornerRadius: 16))
    }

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
        .padding(16)
        .background(Color.card, in: RoundedRectangle(cornerRadius: 16))
    }
}
