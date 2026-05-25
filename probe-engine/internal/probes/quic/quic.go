package quic

import (
	"context"
	"crypto/tls"
	"fmt"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/tunnelscope/probe-engine/pkg/types"
)

const probeName = types.ProbeQUIC

// QUICDialer interface for testing.
type QUICDialer interface {
	DialAddr(ctx context.Context, addr string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error)
}

// defaultDialer wraps the real quic.DialAddr.
type defaultDialer struct{}

func (d *defaultDialer) DialAddr(ctx context.Context, addr string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error) {
	return quic.DialAddr(ctx, addr, tlsConfig, config)
}

type Probe struct {
	dialer QUICDialer
	target string
}

func NewProbe() *Probe {
	return &Probe{
		dialer: &defaultDialer{},
		target: "cloudflare-quic.com:443",
	}
}

func (p *Probe) Name() types.ProbeType {
	return probeName
}

func (p *Probe) Run(ctx context.Context) types.ProbeResult {
	started := time.Now()
	result := types.ProbeResult{
		ProbeType: probeName,
		StartedAt: started,
		Provider:  "quic-go",
	}

	data := map[string]interface{}{
		"target":         p.target,
		"path_inference": "not_tested",
	}

	// Attempt QUIC dial.
	tlsConfig := &tls.Config{NextProtos: []string{"h3", "h3-29"}}

	conn, err := p.dialer.DialAddr(ctx, p.target, tlsConfig, nil)
	if conn != nil {
		_ = conn.CloseWithError(0, "probe complete")
	}
	if err != nil {
		data["supported"] = false
		data["error"] = err.Error()
		result.Status = types.ResultDegraded
		result.Warnings = []string{fmt.Sprintf("QUIC dial failed: %v", err)}
		if ctxErr := ctx.Err(); ctxErr != nil {
			result.Status = types.ResultFailed
			result.Error = ctxErr.Error()
			completeResult(&result, started)
			return result
		}
	} else {
		data["supported"] = true
		result.Status = types.ResultCompleted
	}

	result.Evidence = []types.Evidence{
		quicConnectivityEvidence(data),
		quicPathEvidence(p.target),
	}
	completeResult(&result, started)
	return result
}

func quicConnectivityEvidence(data map[string]interface{}) types.Evidence {
	return types.Evidence{
		ID:               fmt.Sprintf("%s-connectivity-%d", probeName, time.Now().UnixNano()),
		ProbeType:        probeName,
		Timestamp:        time.Now(),
		Source:           types.SourceSystem,
		ObservationLevel: types.ObservationNetworkSignal,
		Subject:          types.SubjectQUICConnectivity,
		Summary:          fmt.Sprintf("QUIC connectivity probe for %s", data["target"]),
		Data:             data,
		Metadata: map[string]string{
			"provider": "quic-go",
		},
	}
}

func quicPathEvidence(target string) types.Evidence {
	return types.Evidence{
		ID:               fmt.Sprintf("%s-path-%d", probeName, time.Now().UnixNano()),
		ProbeType:        probeName,
		Timestamp:        time.Now(),
		Source:           types.SourceSystem,
		ObservationLevel: types.ObservationNotTested,
		Subject:          types.SubjectQUICPath,
		Summary:          "QUIC path comparison is not implemented",
		Data: map[string]interface{}{
			"target":         target,
			"path_inference": "not_tested",
		},
		Metadata: map[string]string{
			"reason": "path comparison not implemented",
		},
	}
}

func completeResult(result *types.ProbeResult, started time.Time) {
	completed := time.Now()
	result.CompletedAt = completed
	result.DurationMS = completed.Sub(started).Milliseconds()
}
