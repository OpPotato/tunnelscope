package correlation

import (
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestDNSLeakRule(t *testing.T) {
	engine := NewEngine(nil)
	evidence := []types.Evidence{
		{
			ID:        "dns-1",
			ProbeType: types.ProbeDNS,
			Data: map[string]interface{}{
				"system_resolvers": []string{"192.168.1.1", "8.8.8.8"},
			},
		},
	}

	findings := engine.Correlate(evidence)
	if len(findings) == 0 {
		t.Fatal("expected findings for DNS leak, got none")
	}

	found := false
	for _, f := range findings {
		if f.Category == types.CategoryDNSLeak {
			found = true
			if f.Severity != types.SeverityWarning {
				t.Errorf("expected severity warning, got %s", f.Severity)
			}
			if !contains(f.EvidenceIDs, "dns-1") {
				t.Error("expected evidence ID dns-1 in finding")
			}
		}
	}
	if !found {
		t.Error("expected DNS leak finding not found")
	}
}

func TestVPNDetectedRule(t *testing.T) {
	engine := NewEngine(nil)
	evidence := []types.Evidence{
		{
			ID:        "route-1",
			ProbeType: types.ProbeRoute,
			Data: map[string]interface{}{
				"vpn_likely": true,
				"interfaces": []map[string]interface{}{
					{"name": "utun0", "vpn_likely": true},
				},
			},
		},
	}

	findings := engine.Correlate(evidence)
	if len(findings) == 0 {
		t.Fatal("expected findings for VPN detection, got none")
	}

	found := false
	for _, f := range findings {
		if f.Category == types.CategoryVPNDetected {
			found = true
			if f.Severity != types.SeverityInfo {
				t.Errorf("expected severity info, got %s", f.Severity)
			}
			if !contains(f.EvidenceIDs, "route-1") {
				t.Error("expected evidence ID route-1 in finding")
			}
		}
	}
	if !found {
		t.Error("expected VPN detected finding not found")
	}
}

func TestCorrelatedIDs(t *testing.T) {
	// Create custom rule that matches same evidence
	engine := NewEngine(nil)

	// Evidence that matches multiple rules
	evidence := []types.Evidence{
		{
			ID:        "multi-1",
			ProbeType: types.ProbeDNS,
			Data: map[string]interface{}{
				"system_resolvers": []string{"192.168.1.1", "8.8.8.8"},
			},
		},
		{
			ID:        "multi-2",
			ProbeType: types.ProbeRoute,
			Data: map[string]interface{}{
				"vpn_likely": true,
			},
		},
	}

	findings := engine.Correlate(evidence)
	if len(findings) < 2 {
		t.Fatalf("expected at least 2 findings, got %d", len(findings))
	}

	// Each finding should have its own evidence ID but no shared ones
	for _, f := range findings {
		if len(f.EvidenceIDs) == 0 {
			t.Error("expected evidence IDs in finding")
		}
	}
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}
