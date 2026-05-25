package types

import (
	"encoding/json"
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

func TestEvidenceIncludesSourceObservationLevelSubjectAndSummary(t *testing.T) {
	ev := Evidence{
		ID:               "ev-1",
		ProbeType:        ProbeDNS,
		Source:           SourceIPAPI,
		ObservationLevel: ObservationConfirmedExternal,
		Subject:          SubjectDNSResolver,
		Summary:          "Resolver 203.0.113.10 observed by ip-api",
		Timestamp:        time.Unix(1, 0).UTC(),
		Data: map[string]interface{}{
			"resolver_ip": "203.0.113.10",
		},
		Metadata: map[string]string{
			"provider": "ip-api",
		},
	}

	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal evidence: %v", err)
	}

	var decoded Evidence
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal evidence: %v", err)
	}

	if decoded.Source != SourceIPAPI {
		t.Fatalf("source = %q, want %q", decoded.Source, SourceIPAPI)
	}
	if decoded.ObservationLevel != ObservationConfirmedExternal {
		t.Fatalf("observation level = %q, want %q", decoded.ObservationLevel, ObservationConfirmedExternal)
	}
	if decoded.Subject != SubjectDNSResolver {
		t.Fatalf("subject = %q, want %q", decoded.Subject, SubjectDNSResolver)
	}
	if decoded.Summary == "" {
		t.Fatal("summary must be populated")
	}
}

func TestProbeResultSerializesStatusWarningsAndEvidence(t *testing.T) {
	result := ProbeResult{
		ProbeType:   ProbeDNS,
		Status:      ResultDegraded,
		Provider:    "local",
		StartedAt:   time.Unix(10, 0).UTC(),
		CompletedAt: time.Unix(12, 0).UTC(),
		DurationMS:  2000,
		Warnings:    []string{"external provider disabled"},
		Evidence: []Evidence{{
			ID:               "ev-local-dns",
			ProbeType:        ProbeDNS,
			Source:           SourceLocalHeuristic,
			ObservationLevel: ObservationSuspectedLocal,
			Subject:          SubjectDNSResolver,
			Summary:          "Local resolver configuration inspected",
			Timestamp:        time.Unix(11, 0).UTC(),
		}},
	}

	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}

	var decoded ProbeResult
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}

	if decoded.Status != ResultDegraded {
		t.Fatalf("status = %q, want %q", decoded.Status, ResultDegraded)
	}
	if len(decoded.Warnings) != 1 {
		t.Fatalf("warnings = %d, want 1", len(decoded.Warnings))
	}
	if len(decoded.Evidence) != 1 {
		t.Fatalf("evidence = %d, want 1", len(decoded.Evidence))
	}
}
