package quic

import (
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestProbeName(t *testing.T) {
	p := NewProbe()
	if p.Name() != types.ProbeQUIC {
		t.Errorf("expected name %s, got %s", types.ProbeQUIC, p.Name())
	}
}

func TestProbeCreation(t *testing.T) {
	p := NewProbe()
	if p == nil {
		t.Fatal("expected probe, got nil")
	}
	if p.target != "cloudflare-quic.com:443" {
		t.Errorf("expected target cloudflare-quic.com:443, got %s", p.target)
	}
}
