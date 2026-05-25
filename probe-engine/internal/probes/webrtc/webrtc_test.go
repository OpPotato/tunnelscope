package webrtc

import (
	"context"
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
	raw := "candidate:842163049 1 udp 1677729535 203.0.113.77 53821 typ srflx raddr 10.0.0.5 rport 53821 generation 0 ufrag abc network-cost 999"
	c := parseICECandidate(raw)
	if c.Type != "srflx" {
		t.Fatalf("type = %q, want srflx", c.Type)
	}
	if c.IP != "203.0.113.77" {
		t.Fatalf("ip = %q, want 203.0.113.77", c.IP)
	}
	if c.IPClass != "public" {
		t.Fatalf("ip class = %q, want public", c.IPClass)
	}
}

type fakeWebRTCCollector struct {
	signals map[string]interface{}
}

func (c fakeWebRTCCollector) CollectSignals(ctx context.Context, url string) (map[string]interface{}, error) {
	return c.signals, nil
}

func TestWebRTCProbeEmitsICEEvidence(t *testing.T) {
	collector := fakeWebRTCCollector{signals: map[string]interface{}{
		"webrtc": map[string]interface{}{
			"iceCandidates": []interface{}{
				map[string]interface{}{"candidate": "candidate:1 1 udp 1 203.0.113.77 10000 typ srflx"},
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
