package webrtc

import (
	"context"
	"strings"
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestProbeName(t *testing.T) {
	p := NewProbe("http://localhost:8080")
	if p.Name() != types.ProbeWebRTC {
		t.Errorf("expected name %s, got %s", types.ProbeWebRTC, p.Name())
	}
}

func TestProbeRunRequiresCollector(t *testing.T) {
	p := NewProbe("http://127.0.0.1:9000/test.html")
	result := p.Run(context.Background())
	if result.Status != types.ResultFailed {
		t.Fatalf("status = %q, want failed", result.Status)
	}
	if result.Error == "" {
		t.Fatal("expected missing collector error")
	}
}

func TestParseCandidateTypeAndIP(t *testing.T) {
	raw := "candidate:842163049 1 udp 1677729535 8.8.8.8 53821 typ srflx raddr 10.0.0.5 rport 53821 generation 0 ufrag abc network-cost 999"
	c := parseICECandidate(raw)
	if c.Type != "srflx" {
		t.Fatalf("type = %q, want srflx", c.Type)
	}
	if c.IP != "8.8.8.8" {
		t.Fatalf("ip = %q, want 8.8.8.8", c.IP)
	}
	if c.IPClass != "public" {
		t.Fatalf("ip class = %q, want public", c.IPClass)
	}
}

func TestClassifyIPSpecialUseAddresses(t *testing.T) {
	tests := []struct {
		name  string
		ip    string
		class string
	}{
		{name: "cgnat", ip: "100.64.0.1", class: "private"},
		{name: "unspecified", ip: "0.0.0.0", class: "private"},
		{name: "multicast", ip: "224.0.0.1", class: "private"},
		{name: "rfc1918", ip: "10.0.0.1", class: "private"},
		{name: "malformed", ip: "not-an-ip", class: "unknown"},
		{name: "rfc5737_test_net_1", ip: "192.0.2.1", class: "private"},
		{name: "rfc5737_test_net_2", ip: "198.51.100.1", class: "private"},
		{name: "rfc5737_test_net_3", ip: "203.0.113.77", class: "private"},
		{name: "public", ip: "8.8.8.8", class: "public"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyIP(tt.ip); got != tt.class {
				t.Fatalf("classifyIP(%q) = %q, want %q", tt.ip, got, tt.class)
			}
		})
	}
}

type fakeWebRTCCollector struct {
	signals map[string]interface{}
}

func (c fakeWebRTCCollector) CollectWebRTCSignals(ctx context.Context, url string) (map[string]interface{}, error) {
	return c.signals, nil
}

func TestWebRTCProbeEmitsICEEvidence(t *testing.T) {
	collector := fakeWebRTCCollector{signals: map[string]interface{}{
		"webrtc": map[string]interface{}{
			"iceCandidates": []interface{}{
				map[string]interface{}{"candidate": "candidate:1 1 udp 1 8.8.8.8 10000 typ srflx"},
			},
		},
	}}
	p := NewProbe("http://127.0.0.1:9000/test.html", WithWebRTCCollector(collector))
	result := p.Run(context.Background())
	if result.Status != types.ResultCompleted {
		t.Fatalf("status = %q error=%q", result.Status, result.Error)
	}
	ev := result.Evidence[0]
	if ev.Source != types.SourceChrome || ev.Subject != types.SubjectWebRTCICE {
		t.Fatalf("source/subject = %q/%q", ev.Source, ev.Subject)
	}
	candidates, ok := ev.Data["candidates"].([]ICECandidate)
	if !ok || len(candidates) != 1 {
		t.Fatalf("expected parsed candidates, got %#v", ev.Data["candidates"])
	}
}

func TestWebRTCProbeExcludesDocumentationRangesFromPublicCandidateIPs(t *testing.T) {
	collector := fakeWebRTCCollector{signals: map[string]interface{}{
		"webrtc": map[string]interface{}{
			"iceCandidates": []interface{}{
				map[string]interface{}{"candidate": "candidate:1 1 udp 1 192.0.2.1 10000 typ srflx"},
				map[string]interface{}{"candidate": "candidate:2 1 udp 1 198.51.100.1 10001 typ srflx"},
				map[string]interface{}{"candidate": "candidate:3 1 udp 1 203.0.113.77 10002 typ srflx"},
			},
		},
	}}
	p := NewProbe("http://127.0.0.1:9000/test.html", WithWebRTCCollector(collector))
	result := p.Run(context.Background())
	if result.Status != types.ResultCompleted {
		t.Fatalf("status = %q error=%q", result.Status, result.Error)
	}
	publicIPs, ok := result.Evidence[0].Data["public_candidate_ips"].([]string)
	if !ok {
		t.Fatalf("public_candidate_ips = %#v", result.Evidence[0].Data["public_candidate_ips"])
	}
	if len(publicIPs) != 0 {
		t.Fatalf("public_candidate_ips = %#v, want none", publicIPs)
	}
}

func TestWebRTCProbeReportsICECollectionErrors(t *testing.T) {
	collector := fakeWebRTCCollector{signals: map[string]interface{}{
		"webrtc": map[string]interface{}{
			"iceCandidates": []interface{}{
				map[string]interface{}{"error": "permission denied"},
			},
		},
	}}
	p := NewProbe("http://127.0.0.1:9000/test.html", WithWebRTCCollector(collector))
	result := p.Run(context.Background())
	if result.Status != types.ResultDegraded {
		t.Fatalf("status = %q error=%q, want degraded", result.Status, result.Error)
	}
	if !strings.Contains(result.Error, "permission denied") {
		t.Fatalf("error = %q, want JS error", result.Error)
	}
	if len(result.Evidence) != 1 {
		t.Fatalf("evidence = %d, want 1", len(result.Evidence))
	}
	errors, ok := result.Evidence[0].Data["collection_errors"].([]string)
	if !ok || len(errors) != 1 || errors[0] != "permission denied" {
		t.Fatalf("collection_errors = %#v", result.Evidence[0].Data["collection_errors"])
	}
}
