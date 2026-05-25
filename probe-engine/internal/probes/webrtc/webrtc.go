package webrtc

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

const probeName = types.ProbeWebRTC

type ICECandidate struct {
	Raw     string `json:"raw"`
	Type    string `json:"type"`
	IP      string `json:"ip"`
	IPClass string `json:"ip_class"`
}

type WebRTCCollector interface {
	CollectWebRTCSignals(ctx context.Context, url string) (map[string]interface{}, error)
}

type ProbeOption func(*Probe)

type Probe struct {
	serverURL string
	collector WebRTCCollector
}

func WithWebRTCCollector(collector WebRTCCollector) ProbeOption {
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
		result.Error = "webrtc signal collector is not configured"
		completeResult(&result, started)
		return result
	}

	signals, err := p.collector.CollectWebRTCSignals(ctx, p.serverURL)
	if err != nil {
		result.Status = types.ResultFailed
		result.Error = fmt.Sprintf("collect webrtc signals: %v", err)
		completeResult(&result, started)
		return result
	}
	completed := time.Now()

	rawCandidates, collectionErrors := extractICECandidateData(signals)
	parsedCandidates := make([]ICECandidate, 0, len(rawCandidates))
	publicCandidateIPs := make([]string, 0, len(rawCandidates))
	seenPublicIPs := make(map[string]struct{})
	for _, raw := range rawCandidates {
		candidate := parseICECandidate(raw)
		parsedCandidates = append(parsedCandidates, candidate)
		if candidate.IPClass == "public" && candidate.IP != "" {
			if _, ok := seenPublicIPs[candidate.IP]; !ok {
				seenPublicIPs[candidate.IP] = struct{}{}
				publicCandidateIPs = append(publicCandidateIPs, candidate.IP)
			}
		}
	}

	data := map[string]interface{}{
		"test_page_url":           p.serverURL,
		"stun_servers":            extractSTUNServers(signals),
		"raw_candidates":          rawCandidates,
		"candidates":              parsedCandidates,
		"public_candidate_ips":    publicCandidateIPs,
		"collection_errors":       collectionErrors,
		"collection_started_at":   started.UTC().Format(time.RFC3339Nano),
		"collection_completed_at": completed.UTC().Format(time.RFC3339Nano),
		"collection_duration_ms":  completed.Sub(started).Milliseconds(),
	}

	result.Status = types.ResultCompleted
	if len(collectionErrors) > 0 {
		result.Status = types.ResultDegraded
		result.Error = fmt.Sprintf("webrtc ice collection errors: %s", strings.Join(collectionErrors, "; "))
		result.Warnings = append(result.Warnings, collectionErrors...)
	}
	result.Evidence = []types.Evidence{webrtcICEEvidence(data)}
	completeResult(&result, started)
	return result
}

func parseICECandidate(raw string) ICECandidate {
	candidate := ICECandidate{Raw: raw, IPClass: "unknown"}
	fields := strings.Fields(raw)
	if len(fields) > 4 {
		candidate.IP = fields[4]
	}
	for i, field := range fields {
		if field == "typ" && i+1 < len(fields) {
			candidate.Type = fields[i+1]
			break
		}
	}
	candidate.IPClass = classifyIP(candidate.IP)
	return candidate
}

func classifyIP(raw string) string {
	if raw == "" {
		return "unknown"
	}
	addr, err := netip.ParseAddr(strings.Trim(raw, "[]"))
	if err != nil {
		return "unknown"
	}
	if isNonPublicIP(addr) {
		return "private"
	}
	if addr.IsGlobalUnicast() {
		return "public"
	}
	return "unknown"
}

func isNonPublicIP(addr netip.Addr) bool {
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() ||
		addr.IsMulticast() ||
		isCGNAT(addr) ||
		isDocumentationRange(addr)
}

func isCGNAT(addr netip.Addr) bool {
	prefix := netip.MustParsePrefix("100.64.0.0/10")
	return addr.Is4() && prefix.Contains(addr)
}

func isDocumentationRange(addr netip.Addr) bool {
	for _, prefix := range []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
	} {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func extractICECandidateData(signals map[string]interface{}) ([]string, []string) {
	webrtcSignals, ok := signals["webrtc"].(map[string]interface{})
	if !ok {
		return nil, nil
	}
	items, ok := webrtcSignals["iceCandidates"].([]interface{})
	if !ok {
		return nil, nil
	}
	candidates := make([]string, 0, len(items))
	errors := make([]string, 0)
	for _, item := range items {
		switch value := item.(type) {
		case string:
			if value != "" {
				candidates = append(candidates, value)
			}
		case map[string]interface{}:
			if message, ok := value["error"].(string); ok && message != "" {
				errors = append(errors, message)
			}
			if raw, ok := value["candidate"].(string); ok && raw != "" {
				candidates = append(candidates, raw)
			}
		}
	}
	return candidates, errors
}

func extractSTUNServers(signals map[string]interface{}) []string {
	webrtcSignals, ok := signals["webrtc"].(map[string]interface{})
	if !ok {
		return nil
	}
	items, ok := webrtcSignals["stunServers"].([]interface{})
	if !ok {
		return nil
	}
	servers := make([]string, 0, len(items))
	for _, item := range items {
		server, ok := item.(string)
		if ok && server != "" {
			servers = append(servers, server)
		}
	}
	return servers
}

func webrtcICEEvidence(data map[string]interface{}) types.Evidence {
	return types.Evidence{
		ID:               fmt.Sprintf("%s-%d", probeName, time.Now().UnixNano()),
		ProbeType:        probeName,
		Timestamp:        time.Now(),
		Source:           types.SourceChrome,
		ObservationLevel: types.ObservationBrowserSignal,
		Subject:          types.SubjectWebRTCICE,
		Summary:          "Chrome WebRTC ICE candidates observed",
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
