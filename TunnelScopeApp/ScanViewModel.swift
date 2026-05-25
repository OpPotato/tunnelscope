import SwiftUI

@MainActor
final class ScanViewModel: ObservableObject {
    @Published var isScanning = false
    @Published var progress: Double = 0
    @Published var currentReport: DiagnosticReport?
    @Published var rawJSON: String?
    @Published var error: String?

    private let engineManager = ProbeEngineManager()
    private var diagnosticClient: DiagnosticClient?
    private var scanTask: Task<Void, Never>?

    func startScan() {
        guard !isScanning else { return }

        isScanning = true
        progress = 0
        currentReport = nil
        rawJSON = nil
        error = nil

        scanTask = Task {
            do {
                let socketURL = try await engineManager.start()
                let client = DiagnosticClient(socketPath: socketURL.path)
                diagnosticClient = client

                try await waitForHealthyEngine(client: client)

                let config = defaultScanConfig()
                for try await event in client.startScan(config: config) {
                    progress = Double(event.progress)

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

                progress = max(progress, 1.0)
                isScanning = false
                engineManager.stop()
            } catch is CancellationError {
                isScanning = false
                engineManager.stop()
            } catch {
                self.error = error.localizedDescription
                isScanning = false
                engineManager.forceStop()
            }

            diagnosticClient = nil
            scanTask = nil
        }
    }

    func stopScan() {
        scanTask?.cancel()
        engineManager.stop()
        isScanning = false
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
        config.localFallbackEnabled = true
        return config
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
