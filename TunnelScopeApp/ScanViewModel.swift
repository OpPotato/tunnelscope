import SwiftUI

@MainActor
final class ScanViewModel: ObservableObject {
    @Published var isScanning = false
    @Published var progress: Double = 0
    @Published var currentReport: DiagnosticReport?
    @Published var rawJSON: String?
    @Published var error: String?
    @Published var currentProbeName: String = ""
    @Published var probeStatuses: [String: String] = [:]
    @Published var externalProvidersEnabled: Bool = true
    @Published var includeBrowserTests: Bool = true
    @Published var includeWebRTCTests: Bool = true
    @Published var dnsProvider: String = "ip-api"

    private let engineManager = ProbeEngineManager()
    private var diagnosticClient: DiagnosticClient?
    private var scanTask: Task<Void, Never>?
    private var scanSessionID: UUID?

    func startScan() {
        guard !isScanning else { return }

        let sessionID = UUID()
        scanSessionID = sessionID
        isScanning = true
        progress = 0
        currentReport = nil
        rawJSON = nil
        error = nil
        currentProbeName = ""
        probeStatuses = [:]

        scanTask = Task { [sessionID] in
            do {
                try Task.checkCancellation()
                guard ownsSession(sessionID) else { return }

                let socketURL = try await engineManager.start()
                try Task.checkCancellation()
                guard ownsSession(sessionID) else {
                    engineManager.stop()
                    return
                }

                let client = DiagnosticClient(socketPath: socketURL.path)
                diagnosticClient = client

                try await waitForHealthyEngine(client: client)
                try Task.checkCancellation()
                guard ownsSession(sessionID) else { return }

                let config = defaultScanConfig()
                try Task.checkCancellation()
                for try await event in client.startScan(config: config) {
                    try Task.checkCancellation()
                    guard ownsSession(sessionID) else { break }

                    progress = Double(event.progress)
                    updateProbeProgress(from: event)

                    if !event.error.isEmpty {
                        error = event.error
                    }

                    if event.hasReport {
                        let report = DiagnosticReportModel(proto: event.report)
                        currentReport = report
                        rawJSON = report.rawJSON
                    }

                    if event.eventType == "scan_completed" || event.eventType == "scan_cancelled" {
                        break
                    }
                }

                finishScan(sessionID: sessionID, markComplete: true)
            } catch is CancellationError {
                finishScan(sessionID: sessionID, markComplete: false)
            } catch {
                failScan(sessionID: sessionID, error: error)
            }
        }
    }

    func stopScan() {
        guard scanSessionID != nil else { return }
        scanTask?.cancel()
        engineManager.stop()
        // Keep the session active until the task observes cancellation and runs
        // cleanup. This prevents a cancelled-but-not-yet-started task from
        // launching an orphan engine after stopScan() has cleared ownership.
    }

    private func ownsSession(_ sessionID: UUID) -> Bool {
        scanSessionID == sessionID
    }

    private func finishScan(sessionID: UUID, markComplete: Bool) {
        guard ownsSession(sessionID) else { return }

        engineManager.stop()

        if markComplete {
            progress = max(progress, 1.0)
        }
        isScanning = false
        diagnosticClient = nil
        scanTask = nil
        scanSessionID = nil
    }

    private func failScan(sessionID: UUID, error: Error) {
        guard ownsSession(sessionID) else { return }

        engineManager.forceStop()
        self.error = error.localizedDescription
        isScanning = false
        diagnosticClient = nil
        scanTask = nil
        scanSessionID = nil
    }

    private func waitForHealthyEngine(client: DiagnosticClient) async throws {
        let deadline = Date().addingTimeInterval(5)
        var lastError: Error?

        while Date() < deadline {
            try Task.checkCancellation()

            do {
                if try await client.health() {
                    return
                }
            } catch {
                lastError = error
            }

            try await Task.sleep(nanoseconds: 100_000_000)
        }

        throw ScanViewModelError.engineNotHealthy(lastError)
    }

    private func defaultScanConfig() -> Diagnostic_ScanConfig {
        var config = Diagnostic_ScanConfig()
        config.probeTimeoutSeconds = 10
        config.totalTimeoutSeconds = 60
        config.externalProvidersEnabled = externalProvidersEnabled
        config.localFallbackEnabled = !externalProvidersEnabled
        config.includeBrowserTests = includeBrowserTests
        config.includeWebrtcTests = includeWebRTCTests
        config.dnsProvider = dnsProvider
        return config
    }

    private func updateProbeProgress(from event: Diagnostic_ScanEvent) {
        let probeName = displayName(for: event)
        guard !probeName.isEmpty else { return }

        currentProbeName = probeName

        let status = displayStatus(for: event)
        if !status.isEmpty {
            probeStatuses[probeName] = status
        }
    }

    private func displayName(for event: Diagnostic_ScanEvent) -> String {
        if !event.type.isEmpty {
            return event.type
        }
        if event.hasResult, !event.result.probeType.isEmpty {
            return event.result.probeType
        }
        return event.probeID
    }

    private func displayStatus(for event: Diagnostic_ScanEvent) -> String {
        if event.hasResult, !event.result.status.isEmpty {
            return event.result.status
        }
        if !event.status.isEmpty {
            return event.status
        }

        switch event.eventType {
        case "probe_started":
            return "started"
        case "probe_completed":
            return "completed"
        case "probe_failed":
            return "failed"
        case "probe_skipped":
            return "skipped"
        case "probe_degraded":
            return "degraded"
        default:
            return ""
        }
    }
}

enum ScanViewModelError: LocalizedError {
    case engineNotHealthy(Error?)

    var errorDescription: String? {
        switch self {
        case .engineNotHealthy(let error):
            if let error {
                return "Probe engine did not become healthy: \(error.localizedDescription)"
            }
            return "Probe engine did not become healthy."
        }
    }
}
