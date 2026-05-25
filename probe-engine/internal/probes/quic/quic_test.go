package quic

import (
	"context"
	"crypto/tls"
	"testing"

	"github.com/quic-go/quic-go"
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

func TestRunReturnsProbeResultWithEvidence(t *testing.T) {
	dialer := &fakeQUICDialer{}
	p := NewProbe()
	p.dialer = dialer

	result := p.Run(context.Background())
	if result.Status != types.ResultCompleted && result.Status != types.ResultDegraded {
		t.Fatalf("status = %q error=%q", result.Status, result.Error)
	}
	if len(result.Evidence) == 0 {
		t.Fatal("expected evidence")
	}
	connectivity := result.Evidence[0]
	if connectivity.Source != types.SourceSystem {
		t.Fatalf("connectivity source = %q, want %q", connectivity.Source, types.SourceSystem)
	}
	if connectivity.Subject != types.SubjectQUICConnectivity {
		t.Fatalf("connectivity subject = %q, want %q", connectivity.Subject, types.SubjectQUICConnectivity)
	}
	if connectivity.ObservationLevel != types.ObservationNetworkSignal {
		t.Fatalf("connectivity observation = %q, want %q", connectivity.ObservationLevel, types.ObservationNetworkSignal)
	}

	if len(result.Evidence) < 2 {
		t.Fatal("expected QUIC connectivity and path evidence")
	}
	path := result.Evidence[1]
	if path.Source != types.SourceSystem {
		t.Fatalf("path source = %q, want %q", path.Source, types.SourceSystem)
	}
	if path.Subject != types.SubjectQUICPath {
		t.Fatalf("path subject = %q, want %q", path.Subject, types.SubjectQUICPath)
	}
	if path.ObservationLevel != types.ObservationNotTested {
		t.Fatalf("path observation = %q, want %q", path.ObservationLevel, types.ObservationNotTested)
	}
	if dialer.tlsConfig == nil {
		t.Fatal("expected TLS config")
	}
	if dialer.tlsConfig.InsecureSkipVerify {
		t.Fatal("did not expect InsecureSkipVerify")
	}
}

type fakeQUICDialer struct {
	tlsConfig *tls.Config
}

func (d *fakeQUICDialer) DialAddr(ctx context.Context, addr string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error) {
	d.tlsConfig = tlsConfig
	return nil, nil
}
