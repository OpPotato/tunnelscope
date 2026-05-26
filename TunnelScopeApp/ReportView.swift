import SwiftUI
import AppKit

struct ReportView: View {
    let report: DiagnosticReport

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                SummaryCard(summary: report.summary)

                let observedLocation = ObservedLocationModel(report: report)
                if observedLocation.hasAnySignal {
                    ObservedLocationCard(location: observedLocation)
                }

                Text("Findings")
                    .font(.title2)
                    .fontWeight(.bold)

                if report.findings.isEmpty {
                    Text("No issues detected")
                        .foregroundColor(.secondary)
                        .padding()
                } else {
                    ForEach(report.findings) { finding in
                        FindingCard(finding: finding)
                    }
                }

                Text("Signals Observed")
                    .font(.title2)
                    .fontWeight(.bold)

                if report.observedSignals.isEmpty {
                    Text("No signals observed")
                        .foregroundColor(.secondary)
                        .padding()
                } else {
                    ForEach(report.observedSignals) { signal in
                        VStack(alignment: .leading) {
                            Text(signal.summary).font(.headline)
                            Text("\(signal.probeType) · \(signal.source) · \(signal.observationLevel)")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .padding(.vertical, 4)
                    }
                }

                if !report.limitations.isEmpty {
                    Text("Limitations")
                        .font(.title2)
                        .fontWeight(.bold)
                    ForEach(report.limitations, id: \.self) { limitation in
                        Text("• \(limitation)")
                            .foregroundColor(.secondary)
                    }
                }

                Button("Copy Raw JSON") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(report.rawJSON, forType: .string)
                }
            }
            .padding()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}


struct ObservedLocationCard: View {
    let location: ObservedLocationModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Observed Location")
                .font(.title3)
                .fontWeight(.bold)

            if let apparentLocation = location.apparentLocation {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Appears as")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Text(apparentLocation)
                        .font(.headline)
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                ObservedLocationRow(title: "Public IP", value: location.publicIP)
                ObservedLocationRow(title: "Network", value: location.network)
                ObservedLocationRow(title: "Hostname", value: location.hostname)
                ObservedLocationRow(title: "DNS resolver", value: location.dnsResolver)
                ObservedLocationRow(title: "Browser", value: location.browserContext)
                ObservedLocationRow(title: "WebRTC", value: location.webRTCStatus)
                ObservedLocationRow(title: "Tunnel hint", value: location.tunnelHint)
            }
        }
        .padding()
        .background(Color.blue.opacity(0.06))
        .cornerRadius(8)
    }
}

struct ObservedLocationRow: View {
    let title: String
    let value: String?

    var body: some View {
        if let value, !value.isEmpty {
            HStack(alignment: .top) {
                Text(title)
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .frame(width: 92, alignment: .leading)
                Text(value)
                    .font(.caption)
                    .textSelection(.enabled)
                Spacer()
            }
        }
    }
}

struct SummaryCard: View {
    let summary: Summary

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Summary")
                    .font(.title3)
                    .fontWeight(.bold)
                Spacer()
                RiskBadge(risk: summary.overallRisk)
            }

            HStack(spacing: 20) {
                SummaryItem(title: "Leaks", value: summary.leakCount, color: .red)
                SummaryItem(title: "Mismatches", value: summary.mismatchCount, color: .orange)
                SummaryItem(title: "VPN Detected", value: summary.vpnLikely ? 1 : 0, color: .blue)
            }
        }
        .padding()
        .background(Color.gray.opacity(0.1))
        .cornerRadius(8)
    }
}

struct SummaryItem: View {
    let title: String
    let value: Int
    let color: Color

    var body: some View {
        VStack {
            Text("\(value)")
                .font(.title)
                .foregroundColor(color)
            Text(title)
                .font(.caption)
                .foregroundColor(.secondary)
        }
    }
}

struct RiskBadge: View {
    let risk: String

    var body: some View {
        Text(risk.uppercased())
            .font(.caption)
            .fontWeight(.bold)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(riskColor.opacity(0.2))
            .foregroundColor(riskColor)
            .cornerRadius(4)
    }

    var riskColor: Color {
        switch risk.lowercased() {
        case "low": return .green
        case "medium": return .orange
        case "high": return .red
        case "critical": return .purple
        default: return .gray
        }
    }
}

struct FindingCard: View {
    let finding: Finding

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(finding.title)
                    .font(.headline)
                Spacer()
                ConfidenceBadge(confidence: finding.confidence)
            }

            Text(finding.explanation)
                .font(.body)
                .foregroundColor(.primary)

            HStack {
                SeverityBadge(severity: finding.severity)
                Text(finding.category)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
        }
        .padding()
        .background(Color.gray.opacity(0.05))
        .cornerRadius(8)
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(severityColor.opacity(0.3), lineWidth: 1)
        )
    }

    var severityColor: Color {
        switch finding.severity.lowercased() {
        case "critical": return .red
        case "warning": return .orange
        default: return .gray
        }
    }
}

struct ConfidenceBadge: View {
    let confidence: Double

    var body: some View {
        Text("\(Int(confidence * 100))%")
            .font(.caption)
            .fontWeight(.semibold)
            .padding(.horizontal, 6)
            .background(Color.blue.opacity(0.1))
            .cornerRadius(4)
    }
}

struct SeverityBadge: View {
    let severity: String

    var body: some View {
        Text(severity.uppercased())
            .font(.caption2)
            .fontWeight(.bold)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(
                severity == "critical" ? Color.red.opacity(0.2) :
                severity == "warning" ? Color.orange.opacity(0.2) :
                Color.gray.opacity(0.2)
            )
            .foregroundColor(
                severity == "critical" ? Color.red :
                severity == "warning" ? Color.orange :
                Color.gray
            )
            .cornerRadius(3)
    }
}
