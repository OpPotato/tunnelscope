package ip

import (
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestProbeName(t *testing.T) {
	p := NewProbe()
	if p.Name() != types.ProbeIP {
		t.Errorf("expected name %s, got %s", types.ProbeIP, p.Name())
	}
}

func TestProbeCreation(t *testing.T) {
	p := NewProbe()
	if p == nil {
		t.Fatal("expected probe, got nil")
	}
	if p.client == nil {
		t.Error("expected HTTP client to be initialized")
	}
}
