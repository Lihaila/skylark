import SwiftUI

struct RulesView: View {
    @EnvironmentObject var store: Store
    @EnvironmentObject var vpn: VPNController
    @State private var adding = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    NavigationLink {
                        CountryPicker()
                    } label: {
                        HStack {
                            Text("Direct country")
                            Spacer()
                            Text(Country.displayName(store.state.settings.homeCountry))
                                .foregroundStyle(.secondary)
                        }
                    }
                } footer: {
                    Text("In Smart mode, sites in this country connect directly. Everything else uses the VPN.")
                }
                Section {
                    if store.state.rules.isEmpty {
                        Text("No custom rules").foregroundStyle(.secondary)
                    }
                    ForEach(store.state.rules) { r in
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(r.value)
                                Text(r.type.label).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            actionBadge(r.action)
                            #if os(macOS)
                            Button(role: .destructive) {
                                store.deleteRule(r.id)
                                vpn.reload()
                            } label: {
                                Image(systemName: "trash")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.borderless)
                            .help(String(localized: "Delete", bundle: .app))
                            #endif
                        }
                        .contentShape(Rectangle())
                        .contextMenu {
                            Button("Delete", role: .destructive) {
                                store.deleteRule(r.id)
                                vpn.reload()
                            }
                        }
                    }
                    .onDelete { idx in
                        for i in idx { store.deleteRule(store.state.rules[i].id) }
                        vpn.reload()
                    }
                } header: {
                    Text("Custom rules")
                } footer: {
                    Text("Rules apply only in Smart mode, from top to bottom.")
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Rules")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button { adding = true } label: { Image(systemName: "plus") }.accessibilityLabel("Add rule")
                }
            }
            .sheet(isPresented: $adding) { AddRuleSheet() }
        }
    }

    @ViewBuilder private func actionBadge(_ a: RuleAction) -> some View {
        switch a {
        case .proxy: Text("VPN").font(.subheadline.weight(.semibold)).foregroundStyle(Color.brand)
        case .direct: Text("Direct").font(.subheadline.weight(.semibold)).foregroundStyle(.green)
        case .reject: Text("Block").font(.subheadline.weight(.semibold)).foregroundStyle(.red)
        }
    }
}

struct CountryPicker: View {
    @EnvironmentObject var store: Store
    @EnvironmentObject var vpn: VPNController
    @Environment(\.dismiss) var dismiss
    @State private var query = ""

    private var all: [(String, String)] {
        Locale.Region.isoRegions.map(\.identifier).filter { $0.count == 2 && $0.allSatisfy(\.isLetter) }
            .map { ($0, Country.displayName($0)) }.sorted { $0.1.localizedCompare($1.1) == .orderedAscending }
    }

    var body: some View {
        List {
            row("", String(localized: "Off", bundle: .app))
            ForEach(all.filter { query.isEmpty || $0.1.localizedCaseInsensitiveContains(query) || $0.0.caseInsensitiveCompare(query) == .orderedSame }, id: \.0) {
                row($0.0, $0.1)
            }
        }
        .searchable(text: $query)
        .navigationTitle("Direct country")
    }

    private func row(_ code: String, _ label: String) -> some View {
        Button {
            store.update { $0.settings.setHomeCountry(code) }
            Task {
                if !code.isEmpty, code != "CN" { await Country.ensureGeoip(code) }
                vpn.reload()
            }
            dismiss()
        } label: {
            HStack {
                Text(label).foregroundStyle(.primary)
                Spacer()
                if Country.normalized(store.state.settings.homeCountry) == code { Image(systemName: "checkmark").foregroundStyle(Color.brand) }
            }
        }
        .buttonStyle(.plain)
    }
}

struct AddRuleSheet: View {
    @Environment(\.dismiss) var dismiss
    @EnvironmentObject var store: Store
    @EnvironmentObject var vpn: VPNController
    @State private var type: RuleType = .domainSuffix
    @State private var value = ""
    @State private var action: RuleAction = .proxy

    var body: some View {
        NavigationStack {
            Form {
                Picker("Type", selection: $type) { ForEach(RuleType.allCases) { Text($0.label).tag($0) } }
                TextField(placeholder, text: $value).disableAutoInput()
                Picker("Action", selection: $action) {
                    Text("VPN").tag(RuleAction.proxy); Text("Direct").tag(RuleAction.direct); Text("Block").tag(RuleAction.reject)
                }.pickerStyle(.segmented)
            }
            .formStyle(.grouped)
            .navigationTitle("Add rule")
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        let v = value.trimmingCharacters(in: .whitespaces)
                        store.addRule(Rule(type: type, value: type == .geoip ? v.uppercased() : v.lowercased(), action: action))
                        vpn.reload()
                        dismiss()
                    }.disabled(value.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
        .macSheetFrame(minWidth: 400, minHeight: 260)
    }

    private var placeholder: String {
        switch type {
        case .ipCidr: String(localized: "e.g. 8.8.8.0/24", bundle: .app)
        case .geoip: String(localized: "Country code, e.g. US, JP, or LAN", bundle: .app)
        default: String(localized: "e.g. google.com", bundle: .app)
        }
    }
}
