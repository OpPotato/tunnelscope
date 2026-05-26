import Foundation

struct ObservedLocationModel: Equatable {
    let apparentLocation: String?
    let publicIP: String?
    let network: String?
    let hostname: String?
    let dnsResolver: String?
    let browserContext: String?
    let webRTCStatus: String?
    let tunnelHint: String?

    var hasAnySignal: Bool {
        [
            apparentLocation,
            publicIP,
            network,
            hostname,
            dnsResolver,
            browserContext,
            webRTCStatus,
            tunnelHint,
        ].contains { signal in
            guard let signal else { return false }
            return !signal.isEmpty
        }
    }

    init(report: DiagnosticReport) {
        var apparentLocation: String?
        var publicIP: String?
        var network: String?
        var hostname: String?
        var dnsResolver: String?
        var browserContext: String?
        var webRTCPublicIPs: [String] = []
        var tailscaleLikely = false
        var vpnInterfaceLikely = false

        for signal in report.observedSignals {
            let data = Self.parseJSONObject(signal.dataJSON)

            switch signal.probeType {
            case "ip":
                publicIP = publicIP ?? Self.string(data, "ip", "query")
                network = network ?? Self.string(data, "org", "as", "isp")
                hostname = hostname ?? Self.string(data, "hostname")
                apparentLocation = apparentLocation ?? Self.location(from: data)

            case "dns":
                dnsResolver = dnsResolver ?? Self.dnsResolver(from: data)

            case "browser":
                browserContext = browserContext ?? Self.browserContext(from: data)

            case "webrtc":
                webRTCPublicIPs.append(contentsOf: Self.stringArray(data, key: "public_candidate_ips"))

            case "route":
                tailscaleLikely = tailscaleLikely || Self.hasTailscaleRoute(in: data)
                vpnInterfaceLikely = vpnInterfaceLikely || Self.hasVPNInterface(in: data)

            default:
                break
            }
        }

        self.apparentLocation = apparentLocation
        self.publicIP = publicIP
        self.network = network
        self.hostname = hostname
        self.dnsResolver = dnsResolver
        self.browserContext = browserContext
        self.webRTCStatus = Self.webRTCStatus(publicIP: publicIP, candidateIPs: webRTCPublicIPs)
        self.tunnelHint = tailscaleLikely ? "Tailscale-like route detected" : (vpnInterfaceLikely ? "VPN-like tunnel interfaces detected" : nil)
    }

    private static func parseJSONObject(_ json: String) -> [String: Any] {
        guard
            let data = json.data(using: .utf8),
            let object = try? JSONSerialization.jsonObject(with: data),
            let dictionary = object as? [String: Any]
        else { return [:] }
        return dictionary
    }

    private static func string(_ dictionary: [String: Any], _ keys: String...) -> String? {
        for key in keys {
            if let value = dictionary[key] as? String {
                let trimmedValue = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmedValue.isEmpty { return trimmedValue }
            }
        }
        return nil
    }

    private static func stringArray(_ dictionary: [String: Any], key: String) -> [String] {
        guard let values = dictionary[key] as? [Any] else { return [] }
        return values.compactMap { value in
            guard let string = value as? String else { return nil }
            let trimmedValue = string.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmedValue.isEmpty ? nil : trimmedValue
        }
    }

    private static func location(from data: [String: Any]) -> String? {
        let parts = [
            string(data, "city"),
            string(data, "regionName", "region"),
            string(data, "country", "countryCode"),
        ].compactMap { $0 }

        guard !parts.isEmpty else { return nil }
        return parts.joined(separator: ", ")
    }

    private static func dnsResolver(from data: [String: Any]) -> String? {
        let resolverIP = stringArray(data, key: "resolver_ips").first
        let raw = data["raw"] as? [String: Any]
        let dns = raw?["dns"] as? [String: Any]
        let geo = dns.flatMap { string($0, "geo") }

        switch (resolverIP, geo) {
        case let (resolverIP?, geo?): return "\(resolverIP) · \(geo)"
        case let (resolverIP?, nil): return resolverIP
        case let (nil, geo?): return geo
        case (nil, nil): return nil
        }
    }

    private static func browserContext(from data: [String: Any]) -> String? {
        let parts = [
            string(data, "timezone"),
            string(data, "language"),
        ].compactMap { $0 }

        guard !parts.isEmpty else { return nil }
        return parts.joined(separator: " · ")
    }

    private static func webRTCStatus(publicIP: String?, candidateIPs: [String]) -> String? {
        let uniqueCandidateIPs = Array(NSOrderedSet(array: candidateIPs)) as? [String] ?? candidateIPs
        guard !uniqueCandidateIPs.isEmpty else { return nil }

        if let publicIP, uniqueCandidateIPs.contains(publicIP) {
            return "Matches public IP: \(publicIP)"
        }
        if publicIP != nil {
            return "Differs from public IP: \(uniqueCandidateIPs.joined(separator: ", "))"
        }
        return "Observed: \(uniqueCandidateIPs.joined(separator: ", "))"
    }

    private static func hasTailscaleRoute(in data: [String: Any]) -> Bool {
        routeDestinations(in: data).contains { destination in
            destination == "100.100.100.100"
                || destination.hasPrefix("100.64")
                || destination.contains("fd7a:115c:a1e0")
        }
    }

    private static func hasVPNInterface(in data: [String: Any]) -> Bool {
        if let count = data["vpn_interface_count"] as? Int, count > 0 { return true }
        if let count = data["vpn_interface_count"] as? Double, count > 0 { return true }

        guard let interfaces = data["interfaces"] as? [[String: Any]] else { return false }
        return interfaces.contains { interface in
            let name = string(interface, "name") ?? ""
            let vpnLikely = interface["vpn_likely"] as? Bool ?? false
            return vpnLikely || name.hasPrefix("utun")
        }
    }

    private static func routeDestinations(in data: [String: Any]) -> [String] {
        guard let routes = data["routes"] as? [[String: Any]] else { return [] }
        return routes.compactMap { string($0, "destination") }
    }
}
