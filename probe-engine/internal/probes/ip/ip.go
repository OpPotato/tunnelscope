package ip

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

const probeName = types.ProbeIP

type Probe struct {
	client                   *http.Client
	externalProvidersEnabled bool
}

type ProbeOption func(*Probe)

func WithExternalProvidersEnabled(enabled bool) ProbeOption {
	return func(p *Probe) {
		p.externalProvidersEnabled = enabled
	}
}

func NewProbe(opts ...ProbeOption) *Probe {
	p := &Probe{
		client:                   &http.Client{Timeout: 10 * time.Second},
		externalProvidersEnabled: true,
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
	}

	if !p.externalProvidersEnabled {
		result.Status = types.ResultSkipped
		result.Warnings = []string{"external IP providers disabled by scan configuration"}
		completeResult(&result, started)
		return result
	}

	data := make(map[string]interface{})
	warnings := make([]string, 0, 2)
	succeeded := make([]string, 0, 2)

	// Try ipinfo.io first.
	ipinfo, err := p.fetch(ctx, "https://ipinfo.io/json")
	if err == nil {
		for k, v := range ipinfo {
			data[k] = v
		}
		succeeded = append(succeeded, "ipinfo.io")
	} else {
		warnings = append(warnings, fmt.Sprintf("ipinfo.io provider failed: %v", err))
	}

	// Try ip-api.com as fallback, preserving ipinfo values when both return a key.
	ipapi, err := p.fetch(ctx, "http://ip-api.com/json/")
	if err == nil {
		for k, v := range ipapi {
			if _, ok := data[k]; !ok {
				data[k] = v
			}
		}
		succeeded = append(succeeded, "ip-api.com")
	} else {
		warnings = append(warnings, fmt.Sprintf("ip-api.com provider failed: %v", err))
	}

	result.Warnings = warnings
	result.Provider = joinProviderNames(succeeded)

	if len(succeeded) == 0 {
		result.Status = types.ResultFailed
		if err := ctx.Err(); err != nil {
			result.Error = err.Error()
		} else if len(warnings) > 0 {
			result.Error = warnings[len(warnings)-1]
		} else {
			result.Error = "no IP providers succeeded"
		}
		completeResult(&result, started)
		return result
	}

	result.Status = types.ResultCompleted
	if len(warnings) > 0 {
		result.Status = types.ResultDegraded
	}
	result.Evidence = []types.Evidence{externalIPEvidence(data, succeeded)}
	completeResult(&result, started)
	return result
}

func externalIPEvidence(data map[string]interface{}, succeeded []string) types.Evidence {
	providerSummary := joinProviderNames(succeeded)
	if providerSummary == "" {
		providerSummary = "unknown provider"
	}

	return types.Evidence{
		ID:               fmt.Sprintf("%s-%d", probeName, time.Now().UnixNano()),
		ProbeType:        probeName,
		Timestamp:        time.Now(),
		Source:           types.SourceSystem,
		ObservationLevel: types.ObservationNetworkSignal,
		Subject:          types.SubjectExternalIP,
		Summary:          fmt.Sprintf("External IP metadata observed via %s", providerSummary),
		Data:             data,
		Metadata: map[string]string{
			"sources": "ipinfo.io;ip-api.com",
		},
	}
}

func joinProviderNames(providers []string) string {
	if len(providers) == 0 {
		return ""
	}
	joined := providers[0]
	for _, provider := range providers[1:] {
		joined += ";" + provider
	}
	return joined
}

func completeResult(result *types.ProbeResult, started time.Time) {
	completed := time.Now()
	result.CompletedAt = completed
	result.DurationMS = completed.Sub(started).Milliseconds()
}

func (p *Probe) fetch(ctx context.Context, url string) (map[string]interface{}, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	return result, nil
}
