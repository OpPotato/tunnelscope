import SwiftUI

@MainActor
final class ScanViewModel: ObservableObject {
    @Published var isScanning = false
    @Published var progress: Double = 0
    @Published var currentReport: DiagnosticReport?
    @Published var error: String?

    private let engineManager = ProbeEngineManager()

    func startScan() {
        isScanning = true
        progress = 0
        currentReport = nil
        error = nil

        Task {
            let progressTask = Task {
                var p: Double = 0
                while p < 0.95 {
                    if Task.isCancelled { break }
                    try? await Task.sleep(nanoseconds: 500_000_000)
                    p += 0.1
                    if p > 0.95 { p = 0.95 }
                    self.progress = p
                }
            }

            let report = await engineManager.runScan()
            progressTask.cancel()

            if let report = report {
                self.progress = 1.0
                self.isScanning = false
                self.currentReport = report
            } else {
                self.error = "Scan failed or produced no report. Is the probe-engine binary built and accessible?"
                self.isScanning = false
            }
        }
    }

    func stopScan() {
        isScanning = false
    }
}

struct DiagnosticReport: Identifiable, Codable {
    let id: String
    let timestamp: Date
    let summary: Summary
    let findings: [Finding]
}

struct Summary: Codable {
    let overallRisk: String
    let leakCount: Int
    let mismatchCount: Int
    let vpnLikely: Bool
}

struct Finding: Identifiable, Codable {
    let id: String
    let category: String
    let severity: String
    let confidence: Double
    let title: String
    let explanation: String
    let evidenceIds: [String]
    let correlatedIds: [String]
}
