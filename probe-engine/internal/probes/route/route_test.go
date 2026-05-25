package route

import (
	"context"
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestProbeName(t *testing.T) {
	p := NewProbe()
	if p.Name() != types.ProbeRoute {
		t.Errorf("expected name %s, got %s", types.ProbeRoute, p.Name())
	}
}

func TestRunReturnsProbeResultWithEvidence(t *testing.T) {
	p := NewProbe()

	result := p.Run(context.Background())
	if result.Status != types.ResultCompleted && result.Status != types.ResultDegraded {
		t.Fatalf("status = %q error=%q", result.Status, result.Error)
	}
	if len(result.Evidence) == 0 {
		t.Fatal("expected evidence")
	}
	evidence := result.Evidence[0]
	if evidence.Source != types.SourceSystem {
		t.Fatalf("source = %q, want %q", evidence.Source, types.SourceSystem)
	}
	if evidence.Subject != types.SubjectRoute {
		t.Fatalf("subject = %q, want %q", evidence.Subject, types.SubjectRoute)
	}
	if evidence.ObservationLevel != types.ObservationNetworkSignal {
		t.Fatalf("observation = %q, want %q", evidence.ObservationLevel, types.ObservationNetworkSignal)
	}
}

func TestIsVPNInterface(t *testing.T) {
	tests := []struct {
		name     string
		expected bool
	}{
		{"utun0", true},
		{"tun0", true},
		{"tap0", true},
		{"ppp0", true},
		{"pptp0", true},
		{"ipsec0", true},
		{"vpn0", true},
		{"someVPN", true},
		{"VPNAdapter", true},
		{"en0", false},
		{"eth0", false},
		{"lo0", false},
		{"bridge0", false},
	}

	for _, tt := range tests {
		result := isVPNInterface(tt.name)
		if result != tt.expected {
			t.Errorf("isVPNInterface(%q) = %v, expected %v", tt.name, result, tt.expected)
		}
	}
}

func TestParseNetstatOutput(t *testing.T) {
	sample := `
Routing tables

Internet:
Destination        Gateway            Flags        Refs      Use   Netif Expire
default            192.168.1.1        UGdSc           0        0     en0
127                127.0.0.1          UCS             0        0     lo0
169.254            link#12            UCS             0        0     en0
192.168.1          link#12            UCS             0        0     en0
`
	routes := parseNetstatOutput(sample)
	if len(routes) == 0 {
		t.Fatal("expected routes, got none")
	}

	var foundDefault bool
	for _, route := range routes {
		if dest, ok := route["destination"].(string); ok && dest == "default" {
			foundDefault = true
			if gw, ok := route["gateway"].(string); !ok || gw != "192.168.1.1" {
				t.Errorf("expected gateway 192.168.1.1, got %v", gw)
			}
		}
	}
	if !foundDefault {
		t.Error("expected to find default route")
	}
}

func TestFindDefaultRoute(t *testing.T) {
	routes := []map[string]interface{}{
		{"destination": "192.168.1.0", "gateway": "link"},
		{"destination": "default", "gateway": "192.168.1.1"},
	}

	result := findDefaultRoute(routes)
	if result == nil {
		t.Fatal("expected default route, got nil")
	}
	if result["gateway"] != "192.168.1.1" {
		t.Errorf("expected gateway 192.168.1.1, got %v", result["gateway"])
	}

	noDefault := []map[string]interface{}{
		{"destination": "192.168.1.0", "gateway": "link"},
	}
	if findDefaultRoute(noDefault) != nil {
		t.Error("expected nil for no default route")
	}
}
