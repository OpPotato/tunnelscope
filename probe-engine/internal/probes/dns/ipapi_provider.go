package dns

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

type IPAPIProvider struct {
	client  *http.Client
	baseURL string
	host    string
}

type IPAPIOption func(*IPAPIProvider)

func WithIPAPIBaseURL(baseURL string) IPAPIOption {
	return func(p *IPAPIProvider) { p.baseURL = baseURL }
}

func WithIPAPIHost(host string) IPAPIOption {
	return func(p *IPAPIProvider) { p.host = host }
}

func NewIPAPIProvider(opts ...IPAPIOption) *IPAPIProvider {
	p := &IPAPIProvider{
		client: &http.Client{Timeout: 10 * time.Second},
		host:   "",
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func (p *IPAPIProvider) Name() string { return "ip-api" }

func (p *IPAPIProvider) Observe(ctx context.Context) (*DNSLeakObservation, error) {
	nonce, err := generateNonce(32)
	if err != nil {
		return nil, err
	}

	host := p.host
	if host == "" {
		host = nonce + ".edns.ip-api.com"
	}

	url := p.baseURL
	if url == "" {
		url = "http://" + host + "/json"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Host = host

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errProviderUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%w: status %d", errProviderUnavailable, resp.StatusCode)
	}

	var raw map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}

	resolverIPs := extractIPAPIResolverIPs(raw)
	if len(resolverIPs) == 0 {
		return nil, fmt.Errorf("%w: no resolver IPs in response", errProviderUnavailable)
	}

	return &DNSLeakObservation{
		Provider:         p.Name(),
		TestID:           nonce,
		ResolverIPs:      resolverIPs,
		Raw:              raw,
		ObservationLevel: types.ObservationConfirmedExternal,
		Source:           types.SourceIPAPI,
		ConfidenceBasis:  "External EDNS provider observed the resolver IP used for the nonce DNS lookup.",
		Caveats:          []string{"ip-api free endpoint uses HTTP and disallows commercial use"},
	}, nil
}

func extractIPAPIResolverIPs(raw map[string]interface{}) []string {
	seen := map[string]bool{}
	var ips []string
	add := func(v interface{}) {
		s, ok := v.(string)
		if !ok || s == "" || strings.Contains(s, ",") {
			return
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return
		}
		normalized := addr.String()
		if seen[normalized] {
			return
		}
		seen[normalized] = true
		ips = append(ips, normalized)
	}
	if dnsObj, ok := raw["dns"].(map[string]interface{}); ok {
		add(dnsObj["ip"])
	}
	if ednsObj, ok := raw["edns"].(map[string]interface{}); ok {
		add(ednsObj["dns"])
	}
	return ips
}
