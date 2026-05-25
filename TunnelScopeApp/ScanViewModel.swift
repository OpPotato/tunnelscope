import SwiftUI
import Combine

class ScanViewModel: ObservableObject {
    @Published var isScanning = false
    @Published var progress: Double = 0
    @Published var currentReport: DiagnosticReport?
    @Published var events: [ScanEvent] = []
    @Published var error: String?

    private var cancellables = Set<AnyCancellable>()
    private let engineManager = ProbeEngineManager()

    func startScan() {
        isScanning = true
        progress = 0
        events = []
        currentReport = nil
        error = nil

        engineManager.startEngine()

        // Simulate progress for demo
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            self.progress = 1.0
            self.isScanning = false
            self.currentReport = self.generateMockReport()
        }
    }

    func stopScan() {
        isScanning = false
        engineManager.stopEngine()
    }

    private func generateMockReport() -> DiagnosticReport {
        return DiagnosticReport(
            id: "mock-report-1",
            timestamp: Date(),
            summary: Summary(
                overallRisk: "medium",
                leakCount: 1,
                mismatchCount: 2,
                vpnLikely: true
            ),
            findings: [
                Finding(
                    id: "f-1",
                    category: "dns_leak",
                    severity: "warning",
                    confidence: 0.75,
                    title: "Potential DNS leak",
                    explanation: "DNS queries may be bypassing the VPN tunnel",
                    evidenceIds: ["ev-1"],
                    correlatedIds: []
                )
            ]
        )
    }
}

struct DiagnosticReport: Identifiable {
    let id: String
    let timestamp: Date
    let summary: Summary
    let findings: [Finding]
}

struct Summary {
    let overallRisk: String
    let leakCount: Int
    let mismatchCount: Int
    let vpnLikely: Bool
}

struct Finding: Identifiable {
    let id: String
    let category: String
    let severity: String
    let confidence: Double
    let title: String
    let explanation: String
    let evidenceIds: [String]
    let correlatedIds: [String]
}
