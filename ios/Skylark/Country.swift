import Foundation

/// Optional direct-routing country/region for Smart mode. Only uses the user's explicit selection.
enum Country {
    /// Normalizes a 2-letter ISO country code, returning "" if unset or invalid.
    static func normalized(_ code: String) -> String {
        let s = code.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return s.count == 2 && s.allSatisfy(\.isASCII) && s.allSatisfy(\.isLetter) ? s : ""
    }

    static func displayName(_ code: String) -> String {
        let c = normalized(code)
        return c.isEmpty ? String(localized: "Off", bundle: .app) : (LanguageSettings.resolvedLocale.localizedString(forRegionCode: c) ?? c)
    }

    /// Country-code top-level domain: almost always the ISO code.
    static func ccTld(_ code: String) -> String { code.uppercased() == "GB" ? "uk" : code.lowercased() }

    static func geoipFile(_ code: String) -> URL { AppGroup.rulesDir.appendingPathComponent("geoip-\(code.lowercased()).srs") }

    /// Downloads the country's IP list once. GitHub first, then jsDelivr mirrors for networks that block GitHub.
    @discardableResult
    static func ensureGeoip(_ code: String) async -> Bool {
        guard !code.isEmpty else { return false }
        let file = geoipFile(code)
        if FileManager.default.fileExists(atPath: file.path) { return true }
        try? FileManager.default.createDirectory(at: AppGroup.rulesDir, withIntermediateDirectories: true)
        let name = "geoip-\(code.lowercased()).srs"
        let urls = ["https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/\(name)",
                    "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/\(name)",
                    "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/\(name)",
                    "https://testingcf.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/\(name)"]
        for u in urls {
            var req = URLRequest(url: URL(string: u)!)
            req.timeoutInterval = 10
            guard let (data, resp) = try? await URLSession.shared.data(for: req),
                  (resp as? HTTPURLResponse)?.statusCode == 200,
                  data.starts(with: Array("SRS".utf8)) else { continue }  // every binary rule set starts with "SRS"
            if (try? data.write(to: file, options: .atomic)) != nil { return true }
        }
        return false
    }
}
