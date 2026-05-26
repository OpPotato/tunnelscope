package report

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func BuildReport(config types.ScanConfig, evidence []types.Evidence, findings []types.Finding) *types.DiagnosticReport {
	report := &types.DiagnosticReport{
		ID:              fmt.Sprintf("report-%d", time.Now().UnixNano()),
		Timestamp:       time.Now(),
		Config:          config,
		Evidence:        evidence,
		Findings:        findings,
		ObservedSignals: evidence,
		Limitations:     limitations(evidence),
	}

	report.Summary = generateSummary(findings)
	RefreshRawJSON(report)
	return report
}

func RefreshRawJSON(report *types.DiagnosticReport) {
	if report == nil {
		return
	}
	report.RawJSON = ""
	raw, err := json.Marshal(report)
	if err != nil {
		report.RawJSON = fmt.Sprintf(`{"error":"failed to encode diagnostic report","detail":%q}`, err.Error())
		return
	}
	report.RawJSON = string(raw)
}

func generateSummary(findings []types.Finding) types.Summary {
	var leakCount, mismatchCount int
	var vpnLikely bool

	for _, f := range findings {
		if f.Category == types.CategoryVPNDetected {
			vpnLikely = true
		}

		if !isRiskFinding(f) {
			continue
		}

		switch f.Category {
		case types.CategoryDNSLeak, types.CategoryWebRTCLeak:
			leakCount++
		case types.CategoryIPMismatch, types.CategoryRouteIssue, types.CategoryBrowserFingerprint, types.CategoryQUICPath:
			mismatchCount++
		}
	}

	overallRisk := calculateRiskFromFindings(findings, leakCount, mismatchCount)

	return types.Summary{
		OverallRisk:   overallRisk,
		LeakCount:     leakCount,
		MismatchCount: mismatchCount,
		VPNLikely:     vpnLikely,
	}
}

func limitations(evidence []types.Evidence) []string {
	result := make([]string, 0)
	for _, ev := range evidence {
		if ev.ObservationLevel != types.ObservationNotTested {
			continue
		}

		if ev.Summary != "" {
			result = append(result, fmt.Sprintf("Not tested: %s", ev.Summary))
			continue
		}
		if ev.Subject != "" {
			result = append(result, fmt.Sprintf("Not tested: %s", ev.Subject))
			continue
		}
		result = append(result, "Not tested: evidence item did not run")
	}
	return result
}

func isRiskFinding(f types.Finding) bool {
	return f.Severity == types.SeverityCritical || f.Severity == types.SeverityWarning
}

func calculateRiskFromFindings(findings []types.Finding, leakCount, mismatchCount int) types.RiskLevel {
	risk := types.RiskLow
	for _, f := range findings {
		risk = maxRisk(risk, riskForFinding(f))
	}

	if leakCount+mismatchCount >= 2 && risk == types.RiskMedium {
		return types.RiskHigh
	}
	if leakCount >= 2 && risk == types.RiskHigh {
		return types.RiskCritical
	}
	return risk
}

func riskForFinding(f types.Finding) types.RiskLevel {
	confidence := effectiveConfidence(f)

	switch f.Category {
	case types.CategoryDNSLeak, types.CategoryWebRTCLeak:
		if f.Severity == types.SeverityCritical && confidence >= 0.8 {
			return types.RiskCritical
		}
		if f.Severity == types.SeverityCritical || (f.Severity == types.SeverityWarning && confidence >= 0.7) {
			return types.RiskHigh
		}
		if f.Severity == types.SeverityWarning {
			return types.RiskMedium
		}
	case types.CategoryRouteIssue, types.CategoryQUICPath, types.CategoryIPMismatch, types.CategoryBrowserFingerprint:
		if f.Severity == types.SeverityCritical {
			return types.RiskHigh
		}
		if f.Severity == types.SeverityWarning {
			return types.RiskMedium
		}
	}

	return types.RiskLow
}

func effectiveConfidence(f types.Finding) float64 {
	if f.Confidence > 0 {
		return f.Confidence
	}

	switch f.Severity {
	case types.SeverityCritical:
		return 0.95
	case types.SeverityWarning:
		return 0.7
	default:
		return 0.3
	}
}

func maxRisk(a, b types.RiskLevel) types.RiskLevel {
	if riskRank(b) > riskRank(a) {
		return b
	}
	return a
}

func riskRank(r types.RiskLevel) int {
	switch r {
	case types.RiskCritical:
		return 4
	case types.RiskHigh:
		return 3
	case types.RiskMedium:
		return 2
	default:
		return 1
	}
}

func calculateRiskLevel(criticals, warnings int) types.RiskLevel {
	if criticals > 0 {
		return types.RiskCritical
	}
	if warnings > 2 {
		return types.RiskHigh
	}
	if warnings > 0 {
		return types.RiskMedium
	}
	return types.RiskLow
}
