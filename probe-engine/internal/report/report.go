package report

import (
	"fmt"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func BuildReport(config types.ScanConfig, evidence []types.Evidence, findings []types.Finding) *types.DiagnosticReport {
	report := &types.DiagnosticReport{
		ID:        fmt.Sprintf("report-%d", time.Now().UnixNano()),
		Timestamp: time.Now(),
		Config:    config,
		Evidence:  evidence,
		Findings:  findings,
	}

	report.Summary = generateSummary(findings)
	return report
}

func generateSummary(findings []types.Finding) types.Summary {
	var leakCount, mismatchCount int
	var vpnLikely bool

	for _, f := range findings {
		switch f.Severity {
		case types.SeverityCritical:
			leakCount++
		case types.SeverityWarning:
			mismatchCount++
		}

		if f.Category == types.CategoryVPNDetected {
			vpnLikely = true
		}
	}

	overallRisk := calculateRiskLevel(leakCount, mismatchCount)

	return types.Summary{
		OverallRisk:   overallRisk,
		LeakCount:     leakCount,
		MismatchCount: mismatchCount,
		VPNLikely:     vpnLikely,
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
