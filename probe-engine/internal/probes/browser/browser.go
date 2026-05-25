package browser

import (
	"context"
	"fmt"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

const probeName = types.ProbeBrowser

type Probe struct {
	serverURL string
	collector SignalCollector
}

type SignalCollector interface {
	CollectSignals(ctx context.Context, url string) (map[string]interface{}, error)
}

type ProbeOption func(*Probe)

func WithSignalCollector(collector SignalCollector) ProbeOption {
	return func(p *Probe) { p.collector = collector }
}

func NewProbe(serverURL string, opts ...ProbeOption) *Probe {
	p := &Probe{
		serverURL: serverURL,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func (p *Probe) Name() types.ProbeType {
	return probeName
}

func (p *Probe) Run(ctx context.Context) types.ProbeResult {
	started := time.Now()
	result := types.ProbeResult{
		ProbeType: probeName,
		StartedAt: started,
		Provider:  string(types.SourceChrome),
	}

	if p.collector == nil {
		result.Status = types.ResultFailed
		result.Error = "browser signal collector is not configured"
		completeResult(&result, started)
		return result
	}

	signals, err := p.collector.CollectSignals(ctx, p.serverURL)
	if err != nil {
		result.Status = types.ResultFailed
		result.Error = fmt.Sprintf("collect browser signals: %v", err)
		completeResult(&result, started)
		return result
	}
	if signals == nil {
		signals = map[string]interface{}{}
	}
	signals["test_page_url"] = p.serverURL

	result.Status = types.ResultCompleted
	result.Evidence = []types.Evidence{browserFingerprintEvidence(signals)}
	completeResult(&result, started)
	return result
}

func browserFingerprintEvidence(data map[string]interface{}) types.Evidence {
	return types.Evidence{
		ID:               fmt.Sprintf("%s-%d", probeName, time.Now().UnixNano()),
		ProbeType:        probeName,
		Timestamp:        time.Now(),
		Source:           types.SourceChrome,
		ObservationLevel: types.ObservationBrowserSignal,
		Subject:          types.SubjectBrowserFingerprint,
		Summary:          "Chrome browser fingerprint signals observed",
		Data:             data,
		Metadata: map[string]string{
			"source": string(types.SourceChrome),
		},
	}
}

func completeResult(result *types.ProbeResult, started time.Time) {
	completed := time.Now()
	result.CompletedAt = completed
	result.DurationMS = completed.Sub(started).Milliseconds()
}
