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
}

typealias DiagnosticReport = DiagnosticReportModel
typealias Summary = SummaryModel
typealias Finding = FindingModel
typealias Evidence = EvidenceModel

extension DiagnosticReportModel {
    init(proto: Diagnostic_DiagnosticReport) {
        self.id = proto.reportID
        self.timestamp = Date(timeIntervalSince1970: TimeInterval(proto.timestamp))
        self.summary = SummaryModel(proto: proto.summary)
        self.findings = proto.findings.map(FindingModel.init(proto:))
        self.observedSignals = proto.observedSignals.map(EvidenceModel.init(proto:))
        self.limitations = proto.limitations
        self.rawJSON = proto.rawJson
    }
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
    }
}
