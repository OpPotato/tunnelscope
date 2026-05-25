package correlation

import (
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestConfirmedDNSResolverRuleIsInformational(t *testing.T) {
	engine := NewEngine(nil)
	evidence := []types.Evidence{
		{
			ID:               "dns-1",
			ProbeType:        types.ProbeDNS,
			ObservationLevel: types.ObservationConfirmedExternal,
			Subject:          types.SubjectDNSResolver,
			Data: map[string]interface{}{
				"resolver_ips": []string{"1.1.1.1"},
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
			if f.Severity != types.SeverityInfo {
				t.Errorf("expected severity info, got %s", f.Severity)
			}
			if !contains(f.EvidenceIDs, "dns-1") {
				t.Error("expected evidence ID dns-1 in finding")
			}
			if f.ConfidenceBasis == "" {
				t.Error("expected confidence basis")
			}
		}
	}
	if !found {
		t.Error("expected DNS resolver finding not found")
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
			ID:               "multi-1",
			ProbeType:        types.ProbeDNS,
			ObservationLevel: types.ObservationConfirmedExternal,
			Subject:          types.SubjectDNSResolver,
			Data: map[string]interface{}{
				"resolver_ips": []string{"1.1.1.1"},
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

func TestNoIPMismatchFindingForIPPresenceOnly(t *testing.T) {
	evidence := []types.Evidence{{
		ID:               "ip-1",
		ProbeType:        types.ProbeIP,
		Source:           types.SourceSystem,
		ObservationLevel: types.ObservationNetworkSignal,
		Subject:          types.SubjectExternalIP,
		Summary:          "External IP observed",
		Data:             map[string]interface{}{"ip": "8.8.8.8", "country": "GB"},
	}}
	findings := NewEngine(nil).Correlate(evidence)
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none", findings)
	}
}

func TestNoDNSLeakForMultipleResolversLocalOnly(t *testing.T) {
	evidence := []types.Evidence{{
		ID:               "dns-1",
		ProbeType:        types.ProbeDNS,
		Source:           types.SourceLocalHeuristic,
		ObservationLevel: types.ObservationSuspectedLocal,
		Subject:          types.SubjectDNSResolver,
		Summary:          "Multiple local resolvers",
		Data:             map[string]interface{}{"resolver_ips": []string{"1.1.1.1", "8.8.8.8"}},
	}}
	findings := NewEngine(nil).Correlate(evidence)
	if len(findings) != 0 {
		t.Fatalf("findings = %#v, want none", findings)
	}
}

func TestWebRTCLeakWhenPublicCandidateDiffersFromExternalIP(t *testing.T) {
	evidence := []types.Evidence{
		{
			ID:               "ip-1",
			ProbeType:        types.ProbeIP,
			Subject:          types.SubjectExternalIP,
			ObservationLevel: types.ObservationNetworkSignal,
			Data:             map[string]interface{}{"ip": "8.8.8.8"},
		},
		{
			ID:               "rtc-1",
			ProbeType:        types.ProbeWebRTC,
			Subject:          types.SubjectWebRTCICE,
			ObservationLevel: types.ObservationBrowserSignal,
			Source:           types.SourceChrome,
			Data:             map[string]interface{}{"public_candidate_ips": []string{"1.1.1.1"}},
		},
	}
	findings := NewEngine(nil).Correlate(evidence)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	if findings[0].Category != types.CategoryWebRTCLeak {
		t.Fatalf("category = %q", findings[0].Category)
	}
	if findings[0].ConfidenceBasis == "" {
		t.Fatal("expected confidence basis")
	}
}

func TestWebRTCLeakConfidenceIgnoresUnrelatedEvidence(t *testing.T) {
	baseEvidence := []types.Evidence{
		{
			ID:               "ip-1",
			ProbeType:        types.ProbeIP,
			Subject:          types.SubjectExternalIP,
			ObservationLevel: types.ObservationNetworkSignal,
			Data:             map[string]interface{}{"ip": "8.8.8.8"},
		},
		{
			ID:               "rtc-1",
			ProbeType:        types.ProbeWebRTC,
			Subject:          types.SubjectWebRTCICE,
			ObservationLevel: types.ObservationBrowserSignal,
			Source:           types.SourceChrome,
			Data:             map[string]interface{}{"public_candidate_ips": []string{"1.1.1.1"}},
		},
	}
	baseFinding := requireWebRTCLeakFinding(t, NewEngine(nil).Correlate(baseEvidence))

	withUnrelatedEvidence := append([]types.Evidence{}, baseEvidence...)
	withUnrelatedEvidence = append(withUnrelatedEvidence,
		types.Evidence{
			ID:               "dns-1",
			ProbeType:        types.ProbeDNS,
			Subject:          types.SubjectDNSResolver,
			ObservationLevel: types.ObservationConfirmedExternal,
			Data:             map[string]interface{}{"resolver_ips": []string{"9.9.9.9"}},
		},
		types.Evidence{
			ID:               "route-1",
			ProbeType:        types.ProbeRoute,
			Subject:          types.SubjectRoute,
			ObservationLevel: types.ObservationNetworkSignal,
			Data:             map[string]interface{}{"vpn_likely": false},
		},
		types.Evidence{
			ID:               "browser-1",
			ProbeType:        types.ProbeBrowser,
			Subject:          types.SubjectBrowserFingerprint,
			ObservationLevel: types.ObservationBrowserSignal,
			Data:             map[string]interface{}{"timezone": "Europe/London"},
		},
	)
	findingWithUnrelatedEvidence := requireWebRTCLeakFinding(t, NewEngine(nil).Correlate(withUnrelatedEvidence))

	if findingWithUnrelatedEvidence.Confidence != baseFinding.Confidence {
		t.Fatalf("confidence with unrelated evidence = %v, want %v", findingWithUnrelatedEvidence.Confidence, baseFinding.Confidence)
	}
	if findingWithUnrelatedEvidence.Severity != baseFinding.Severity {
		t.Fatalf("severity with unrelated evidence = %q, want %q", findingWithUnrelatedEvidence.Severity, baseFinding.Severity)
	}
}

func TestWebRTCLeakConfidenceIgnoresSameSubjectNonSupportingEvidence(t *testing.T) {
	baseEvidence := []types.Evidence{
		{
			ID:               "ip-1",
			ProbeType:        types.ProbeIP,
			Subject:          types.SubjectExternalIP,
			ObservationLevel: types.ObservationNetworkSignal,
			Data:             map[string]interface{}{"ip": "8.8.8.8"},
		},
		{
			ID:               "rtc-1",
			ProbeType:        types.ProbeWebRTC,
			Subject:          types.SubjectWebRTCICE,
			ObservationLevel: types.ObservationBrowserSignal,
			Source:           types.SourceChrome,
			Data:             map[string]interface{}{"public_candidate_ips": []string{"1.1.1.1"}},
		},
	}
	baseFinding := requireWebRTCLeakFinding(t, NewEngine(nil).Correlate(baseEvidence))

	withNonSupportingWebRTC := append([]types.Evidence{}, baseEvidence...)
	withNonSupportingWebRTC = append(withNonSupportingWebRTC,
		types.Evidence{
			ID:               "rtc-empty",
			ProbeType:        types.ProbeWebRTC,
			Subject:          types.SubjectWebRTCICE,
			ObservationLevel: types.ObservationBrowserSignal,
			Source:           types.SourceChrome,
			Data:             map[string]interface{}{"public_candidate_ips": []string{}},
		},
	)
	findingWithNonSupportingWebRTC := requireWebRTCLeakFinding(t, NewEngine(nil).Correlate(withNonSupportingWebRTC))

	if findingWithNonSupportingWebRTC.Confidence != baseFinding.Confidence {
		t.Fatalf("confidence with non-supporting WebRTC evidence = %v, want %v", findingWithNonSupportingWebRTC.Confidence, baseFinding.Confidence)
	}
	if findingWithNonSupportingWebRTC.Severity != baseFinding.Severity {
		t.Fatalf("severity with non-supporting WebRTC evidence = %q, want %q", findingWithNonSupportingWebRTC.Severity, baseFinding.Severity)
	}
	if contains(findingWithNonSupportingWebRTC.EvidenceIDs, "rtc-empty") {
		t.Fatalf("evidence IDs = %#v, should not include non-supporting WebRTC evidence", findingWithNonSupportingWebRTC.EvidenceIDs)
	}
}

func requireWebRTCLeakFinding(t *testing.T, findings []types.Finding) types.Finding {
	t.Helper()
	for _, finding := range findings {
		if finding.Category == types.CategoryWebRTCLeak {
			return finding
		}
	}
	t.Fatalf("missing WebRTC leak finding in %#v", findings)
	return types.Finding{}
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}
