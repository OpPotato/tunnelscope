import Foundation
@testable import TunnelScope

private let observedLocationModelCheck: Void = {
    let report = DiagnosticReportModel(
        id: "report-1",
        timestamp: Date(timeIntervalSince1970: 0),
        summary: SummaryModel(overallRisk: "low", leakCount: 0, mismatchCount: 0, vpnLikely: true),
        findings: [],
        observedSignals: [
            EvidenceModel(
                id: "ip-1",
                probeType: "ip",
                source: "system",
                observationLevel: "observed_network_signal",
                subject: "external_ip",
                summary: "External IP metadata observed",
                dataJSON: #"{"ip":"131.111.184.89","city":"London","region":"England","country":"GB","org":"AS786 Jisc Services Limited","hostname":"nat-184-89.net.cam.ac.uk"}"#,
                metadata: [:]
            ),
            EvidenceModel(
                id: "dns-1",
                probeType: "dns",
                source: "ip_api",
                observationLevel: "confirmed_external_observation",
                subject: "dns_resolver",
                summary: "DNS resolver observed",
                dataJSON: #"{"resolver_ips":["162.158.215.89"],"raw":{"dns":{"geo":"United Kingdom - Cloudflare, Inc.","ip":"162.158.215.89"}}}"#,
                metadata: [:]
            ),
            EvidenceModel(
                id: "browser-1",
                probeType: "browser",
                source: "chrome",
                observationLevel: "observed_browser_signal",
                subject: "browser_fingerprint",
                summary: "Browser observed",
                dataJSON: #"{"timezone":"Europe/London","language":"en-GB"}"#,
                metadata: [:]
            ),
            EvidenceModel(
                id: "webrtc-1",
                probeType: "webrtc",
                source: "chrome",
                observationLevel: "observed_browser_signal",
                subject: "webrtc_ice",
                summary: "WebRTC observed",
                dataJSON: #"{"public_candidate_ips":["131.111.184.89"]}"#,
                metadata: [:]
            ),
            EvidenceModel(
                id: "route-1",
                probeType: "route",
                source: "system",
                observationLevel: "observed_network_signal",
                subject: "route",
                summary: "Route observed",
                dataJSON: #"{"vpn_interface_count":9,"routes":[{"destination":"100.64/10"},{"destination":"100.100.100.100"},{"destination":"fd7a:115c:a1e0::/48"}]}"#,
                metadata: [:]
            ),
        ],
        limitations: [],
        rawJSON: "{}"
    )

    let location = ObservedLocationModel(report: report)

    precondition(location.apparentLocation == "London, England, GB")
    precondition(location.publicIP == "131.111.184.89")
    precondition(location.network == "AS786 Jisc Services Limited")
    precondition(location.hostname == "nat-184-89.net.cam.ac.uk")
    precondition(location.dnsResolver == "162.158.215.89 · United Kingdom - Cloudflare, Inc.")
    precondition(location.browserContext == "Europe/London · en-GB")
    precondition(location.webRTCStatus == "Matches public IP: 131.111.184.89")
    precondition(location.tunnelHint == "Tailscale-like route detected")
    return ()
}()
