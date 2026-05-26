import Foundation

struct DiagnosticReportModel: Identifiable, Codable {
    let id: String
    let timestamp: Date
    let summary: SummaryModel
    let findings: [FindingModel]
    let observedSignals: [EvidenceModel]
    let limitations: [String]
    let rawJSON: String
}

struct SummaryModel: Codable {
    let overallRisk: String
    let leakCount: Int
    let mismatchCount: Int
    let vpnLikely: Bool
}

struct FindingModel: Identifiable, Codable {
    let id: String
    let category: String
    let severity: String
    let confidence: Double
    let title: String
    let explanation: String
    let evidenceIds: [String]
    let correlatedIds: [String]
    let confidenceBasis: String
}

struct EvidenceModel: Identifiable, Codable {
    let id: String
    let probeType: String
    let source: String
    let observationLevel: String
    let subject: String
    let summary: String
    let dataJSON: String
    let metadata: [String: String]
}

typealias DiagnosticReport = DiagnosticReportModel
typealias Summary = SummaryModel
typealias Finding = FindingModel
typealias Evidence = EvidenceModel

extension DiagnosticReportModel {
    init(proto: Diagnostic_DiagnosticReport) {
        let id = proto.reportID
        let timestamp = Date(timeIntervalSince1970: TimeInterval(proto.timestamp))
        let summary = SummaryModel(proto: proto.summary)
        let findings = proto.findings.map(FindingModel.init(proto:))
        let observedSignals = proto.observedSignals.map(EvidenceModel.init(proto:))
        let limitations = proto.limitations

        self.id = id
        self.timestamp = timestamp
        self.summary = summary
        self.findings = findings
        self.observedSignals = observedSignals
        self.limitations = limitations
        self.rawJSON = Self.rawJSON(
            preferredRawJSON: proto.rawJson,
            id: id,
            timestamp: timestamp,
            summary: summary,
            findings: findings,
            observedSignals: observedSignals,
            limitations: limitations
        )
    }

    private static func rawJSON(
        preferredRawJSON: String,
        id: String,
        timestamp: Date,
        summary: SummaryModel,
        findings: [FindingModel],
        observedSignals: [EvidenceModel],
        limitations: [String]
    ) -> String {
        let trimmedRawJSON = preferredRawJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedRawJSON.isEmpty {
            return preferredRawJSON
        }

        let payload = RawDiagnosticReportPayload(
            id: id,
            timestamp: timestamp,
            summary: summary,
            findings: findings,
            observedSignals: observedSignals,
            limitations: limitations
        )

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]

        do {
            let data = try encoder.encode(payload)
            return String(data: data, encoding: .utf8) ?? #"{"error":"failed to encode diagnostic report"}"#
        } catch {
            return rawJSONErrorObject(error)
        }
    }

    private static func rawJSONErrorObject(_ error: Error) -> String {
        let payload = [
            "error": "failed to encode diagnostic report",
            "detail": error.localizedDescription,
        ]
        guard
            let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]),
            let json = String(data: data, encoding: .utf8)
        else {
            return #"{"error":"failed to encode diagnostic report"}"#
        }
        return json
    }
}

private struct RawDiagnosticReportPayload: Encodable {
    let id: String
    let timestamp: Date
    let summary: SummaryModel
    let findings: [FindingModel]
    let observedSignals: [EvidenceModel]
    let limitations: [String]
}

extension SummaryModel {
    init(proto: Diagnostic_Summary) {
        self.overallRisk = proto.overallRisk
        self.leakCount = Int(proto.leakCount)
        self.mismatchCount = Int(proto.mismatchCount)
        self.vpnLikely = proto.vpnLikely
    }
}

extension FindingModel {
    init(proto: Diagnostic_Finding) {
        self.id = proto.id
        self.category = proto.category
        self.severity = proto.severity
        self.confidence = Double(proto.confidence)
        self.title = proto.title
        self.explanation = proto.explanation
        self.evidenceIds = proto.evidenceIds
        self.correlatedIds = proto.correlatedIds
        self.confidenceBasis = proto.confidenceBasis
    }
}

extension EvidenceModel {
    init(proto: Diagnostic_Evidence) {
        self.id = proto.id
        self.probeType = proto.probeType
        self.source = proto.source
        self.observationLevel = proto.observationLevel
        self.subject = proto.subject
        self.summary = proto.summary
        self.dataJSON = proto.dataJson
        self.metadata = proto.metadata
    }
}
