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
	if result.Evidence[0].Source == "" {
		t.Fatal("expected evidence source")
	}
	if result.Evidence[0].Subject == "" {
		t.Fatal("expected evidence subject")
	}

	if len(result.Evidence) < 2 {
		t.Fatal("expected QUIC connectivity and path evidence")
	}
	if result.Evidence[1].Subject != types.SubjectQUICPath {
		t.Fatalf("path subject = %q, want %q", result.Evidence[1].Subject, types.SubjectQUICPath)
	}
	if result.Evidence[1].ObservationLevel != types.ObservationNotTested {
		t.Fatalf("path observation = %q, want %q", result.Evidence[1].ObservationLevel, types.ObservationNotTested)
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
