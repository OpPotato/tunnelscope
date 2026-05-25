package webrtc

import (
	"context"
	"fmt"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

const probeName = types.ProbeWebRTC

type Probe struct {
	serverURL string
}

func NewProbe(serverURL string) *Probe {
	return &Probe{
		serverURL: serverURL,
	}
}

func (p *Probe) Name() types.ProbeType {
	return probeName
}

func (p *Probe) Run(ctx context.Context) (*types.Evidence, error) {
	data := make(map[string]interface{})
	data["description"] = "WebRTC leak test requested"
	data["test_page_url"] = p.serverURL
	data["methodology"] = "Playwright-based headless Chrome test via HTTP server collect endpoint"

	evidence := &types.Evidence{
		ID:        fmt.Sprintf("%s-%d", probeName, time.Now().UnixNano()),
		ProbeType: probeName,
		Timestamp: time.Now(),
		Data:      data,
	}

	return evidence, nil
}
