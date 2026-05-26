package report

import (
	"strings"
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestBuildReport(t *testing.T) {
	config := types.ScanConfig{Probes: []types.ProbeType{types.ProbeIP, types.ProbeDNS}}
	evidence := []types.Evidence{
		{ID: "ev1", ProbeType: types.ProbeIP},
	}
	findings := []types.Finding{
		{ID: "f1", Category: types.CategoryIPMismatch, Severity: types.SeverityWarning},
	}

	report := BuildReport(config, evidence, findings)
	if report == nil {
		t.Fatal("expected report, got nil")
	}
	if len(report.Evidence) != 1 {
		t.Errorf("expected 1 evidence, got %d", len(report.Evidence))
	}
	if len(report.Findings) != 1 {
		t.Errorf("expected 1 finding, got %d", len(report.Findings))
	}
}

func TestBuildReportIncludesObservedSignalsAndLimitations(t *testing.T) {
	evidence := []types.Evidence{{
		ID:               "ev-1",
		Subject:          types.SubjectQUICPath,
		ObservationLevel: types.ObservationNotTested,
		Summary:          "QUIC path inference not tested",
	}}
	findings := []types.Finding{}
	r := BuildReport(types.ScanConfig{}, evidence, findings)
	if len(r.ObservedSignals) != 1 {
		t.Fatalf("observed signals = %d, want 1", len(r.ObservedSignals))
	}
	if len(r.Limitations) == 0 {
		t.Fatal("expected limitation for not-tested evidence")
	}
}

func TestBuildReportRawJSONIncludesFullEvidenceAndProbeResults(t *testing.T) {
	evidence := []types.Evidence{{
		ID:               "ev-full",
		ProbeType:        types.ProbeDNS,
		Source:           types.SourceIPAPI,
		ObservationLevel: types.ObservationConfirmedExternal,
		Subject:          types.SubjectDNSResolver,
		Summary:          "resolver observed",
		Data:             map[string]interface{}{"resolver_ips": []string{"8.8.8.8"}},
		Metadata:         map[string]string{"provider": "ip-api"},
	}}
	r := BuildReport(types.ScanConfig{}, evidence, nil)
	r.ProbeResults = []types.ProbeResult{{ProbeType: types.ProbeDNS, Status: types.ResultCompleted, Evidence: evidence}}
	RefreshRawJSON(r)

	if r.RawJSON == "" {
		t.Fatal("expected raw JSON")
	}
	for _, want := range []string{"probe_results", "evidence", "resolver_ips", "metadata", "observed_signals"} {
		if !strings.Contains(r.RawJSON, want) {
			t.Fatalf("raw JSON missing %q: %s", want, r.RawJSON)
		}
	}
}

func TestSummaryRiskLevels(t *testing.T) {
	tests := []struct {
		name      string
		criticals int
		warnings  int
		expected  types.RiskLevel
	}{
		{"low", 0, 0, types.RiskLow},
		{"medium", 0, 1, types.RiskMedium},
		{"medium-2", 0, 2, types.RiskMedium},
		{"high", 0, 3, types.RiskHigh},
		{"critical", 1, 0, types.RiskCritical},
		{"critical-overrides", 1, 5, types.RiskCritical},
	}

	for _, tt := range tests {
		result := calculateRiskLevel(tt.criticals, tt.warnings)
		if result != tt.expected {
			t.Errorf("%s: expected %s, got %s", tt.name, tt.expected, result)
		}
	}
}

func TestReportSummaryCounts(t *testing.T) {
	findings := []types.Finding{
		{Category: types.CategoryDNSLeak, Severity: types.SeverityCritical},
		{Category: types.CategoryIPMismatch, Severity: types.SeverityWarning},
		{Category: types.CategoryIPMismatch, Severity: types.SeverityWarning},
		{Category: types.CategoryVPNDetected, Severity: types.SeverityInfo},
	}

	summary := generateSummary(findings)
	if summary.LeakCount != 1 {
		t.Errorf("expected leak count 1, got %d", summary.LeakCount)
	}
	if summary.MismatchCount != 2 {
		t.Errorf("expected mismatch count 2, got %d", summary.MismatchCount)
	}
	if summary.OverallRisk != types.RiskCritical {
		t.Errorf("expected risk CRITICAL, got %s", summary.OverallRisk)
	}
	if !summary.VPNLikely {
		t.Error("expected VPN likely to be true")
	}
}

func TestRouteIssueDoesNotMakeVPNLikely(t *testing.T) {
	summary := generateSummary([]types.Finding{
		{Category: types.CategoryRouteIssue, Severity: types.SeverityWarning},
	})

	if summary.VPNLikely {
		t.Fatal("route issue should not make VPN likely")
	}
}

func TestVPNDetectedMakesVPNLikely(t *testing.T) {
	summary := generateSummary([]types.Finding{
		{Category: types.CategoryVPNDetected, Severity: types.SeverityInfo},
	})

	if !summary.VPNLikely {
		t.Fatal("VPN detected finding should make VPN likely")
	}
}
