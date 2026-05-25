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
	client *http.Client
}

func NewProbe() *Probe {
	return &Probe{
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

func (p *Probe) Name() types.ProbeType {
	return probeName
}

func (p *Probe) Run(ctx context.Context) (*types.Evidence, error) {
	data := make(map[string]interface{})

	// Try ipinfo.io
	ipinfo, err := p.fetch(ctx, "https://ipinfo.io/json")
	if err == nil {
		for k, v := range ipinfo {
			data[k] = v
		}
	}

	// Try ip-api.com as fallback
	ipapi, err := p.fetch(ctx, "http://ip-api.com/json/")
	if err == nil {
		for k, v := range ipapi {
			if _, ok := data[k]; !ok {
				data[k] = v
			}
		}
	}

	evidence := &types.Evidence{
		ID:        fmt.Sprintf("%s-%d", probeName, time.Now().UnixNano()),
		ProbeType: probeName,
		Timestamp: time.Now(),
		Data:      data,
		Metadata: map[string]string{
			"sources": "ipinfo.io;ip-api.com",
		},
	}

	return evidence, nil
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
