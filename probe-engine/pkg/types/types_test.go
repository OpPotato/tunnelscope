package types

import (
	"testing"
	"time"
)

func TestEvidenceCreation(t *testing.T) {
	ev := Evidence{
		ID:        "test-ev-1",
		ProbeType: ProbeDNS,
		Timestamp: time.Now(),
		Data: map[string]interface{}{
			"queries": []string{"example.com"},
		},
		Metadata: map[string]string{
			"server": "8.8.8.8",
		},
	}
	if ev.ID != "test-ev-1" {
		t.Errorf("expected ID 'test-ev-1', got '%s'", ev.ID)
	}
	if ev.ProbeType != ProbeDNS {
		t.Errorf("expected ProbeType 'dns', got '%s'", ev.ProbeType)
	}
}

func TestFindingCreation(t *testing.T) {
	finding := Finding{
		ID:          "find-1",
		Category:    CategoryDNSLeak,
		Severity:    SeverityWarning,
		Confidence:  0.85,
		Title:       "DNS leak detected",
		Explanation: "DNS queries exiting via ISP resolver",
	}
	if finding.Category != CategoryDNSLeak {
		t.Errorf("expected category 'dns_leak', got '%s'", finding.Category)
	}
	if finding.Confidence != 0.85 {
		t.Errorf("expected confidence 0.85, got %f", finding.Confidence)
	}
}
