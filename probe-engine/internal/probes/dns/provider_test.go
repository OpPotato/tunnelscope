package dns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func TestGenerateNonceIs32LowercaseAlphaNum(t *testing.T) {
	nonce, err := generateNonce(32)
	if err != nil {
		t.Fatalf("generate nonce: %v", err)
	}
	if len(nonce) != 32 {
		t.Fatalf("nonce length = %d, want 32", len(nonce))
	}
	for _, r := range nonce {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') {
			t.Fatalf("nonce contains invalid rune %q in %q", r, nonce)
		}
	}
}

func TestIPAPIProviderParsesResolverObservation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.Host, ".edns.ip-api.com") && r.Host != "example.test" {
			t.Fatalf("unexpected host: %s", r.Host)
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"dns": map[string]interface{}{
				"ip":  "203.0.113.53",
				"geo": "London, England, GB",
			},
			"edns": map[string]interface{}{
				"ip": "198.51.100.10",
			},
		})
	}))
	defer srv.Close()

	provider := NewIPAPIProvider(WithIPAPIBaseURL(srv.URL), WithIPAPIHost("example.test"))
	obs, err := provider.Observe(context.Background())
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	if obs.Provider != "ip-api" {
		t.Fatalf("provider = %q, want ip-api", obs.Provider)
	}
	if len(obs.ResolverIPs) != 1 || obs.ResolverIPs[0] != "203.0.113.53" {
		t.Fatalf("resolver IPs = %v, want [203.0.113.53]", obs.ResolverIPs)
	}
	if obs.ObservationLevel != types.ObservationConfirmedExternal {
		t.Fatalf("observation level = %q", obs.ObservationLevel)
	}
}

type failingProvider struct {
	name string
	err  error
}

func (p failingProvider) Name() string { return p.name }
func (p failingProvider) Observe(ctx context.Context) (*DNSLeakObservation, error) {
	return nil, p.err
}

type staticProvider struct {
	name string
	obs  *DNSLeakObservation
}

func (p staticProvider) Name() string { return p.name }
func (p staticProvider) Observe(ctx context.Context) (*DNSLeakObservation, error) {
	return p.obs, nil
}

func TestDNSProbeFallsBackToLocalProvider(t *testing.T) {
	external := failingProvider{name: "ip-api", err: errProviderUnavailable}
	local := staticProvider{
		name: "local",
		obs: &DNSLeakObservation{
			Provider:         "local",
			ResolverIPs:      []string{"192.0.2.1"},
			ObservationLevel: types.ObservationSuspectedLocal,
			Source:           types.SourceLocalHeuristic,
		},
	}
	p := NewProbe(WithProviders(external, local))
	result := p.Run(context.Background())
	if result.Status != types.ResultDegraded {
		t.Fatalf("status = %q, want degraded", result.Status)
	}
	if result.Provider != "local" {
		t.Fatalf("provider = %q, want local", result.Provider)
	}
	if len(result.Warnings) == 0 {
		t.Fatal("expected fallback warning")
	}
}

func TestIPAPIProviderRejectsEDNSOnlyResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"edns": map[string]interface{}{
				"ip": "198.51.100.10",
			},
		})
	}))
	defer srv.Close()

	provider := NewIPAPIProvider(WithIPAPIBaseURL(srv.URL), WithIPAPIHost("example.test"))
	obs, err := provider.Observe(context.Background())
	if err == nil {
		t.Fatalf("expected provider unavailable error, got observation %+v", obs)
	}
}

func TestIPAPIProviderRejectsMalformedDNSResolverIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"dns": map[string]interface{}{
				"ip": "not-an-ip",
			},
		})
	}))
	defer srv.Close()

	provider := NewIPAPIProvider(WithIPAPIBaseURL(srv.URL), WithIPAPIHost("example.test"))
	obs, err := provider.Observe(context.Background())
	if err == nil {
		t.Fatalf("expected provider unavailable error, got observation %+v", obs)
	}
}

func TestDNSProbeNilProviderDoesNotPanic(t *testing.T) {
	p := NewProbe(WithProviders(nil))

	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("Run panicked with nil provider: %v", recovered)
		}
	}()
	result := p.Run(context.Background())
	if result.Status != types.ResultFailed {
		t.Fatalf("status = %q, want failed", result.Status)
	}
	if len(result.Warnings) == 0 {
		t.Fatal("expected warning for nil provider")
	}
}

func TestIPAPIProviderBaseURLUsesGeneratedEDNSHostByDefault(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"dns": map[string]interface{}{
				"ip": "203.0.113.53",
			},
		})
	}))
	defer srv.Close()

	provider := NewIPAPIProvider(WithIPAPIBaseURL(srv.URL))
	if _, err := provider.Observe(context.Background()); err != nil {
		t.Fatalf("observe: %v", err)
	}
	if !strings.HasSuffix(gotHost, ".edns.ip-api.com") {
		t.Fatalf("host = %q, want generated edns ip-api host", gotHost)
	}
}

func TestLocalProviderDoesNotQueryPublicResolversByDefault(t *testing.T) {
	called := false
	provider := NewLocalProvider(
		WithLocalResolverDiscovery(func(context.Context) ([]string, error) {
			return []string{"192.168.1.1"}, nil
		}),
		WithLocalPublicResolverQuery(func(context.Context, string) []map[string]interface{} {
			called = true
			return []map[string]interface{}{{"resolver": "8.8.8.8:53"}}
		}),
	)

	obs, err := provider.Observe(context.Background())
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	if called {
		t.Fatal("local provider must not query public resolvers by default")
	}
	if _, ok := obs.Raw["public_resolver_results"]; ok {
		t.Fatalf("raw observation includes public resolver results: %#v", obs.Raw)
	}
}

func TestLocalProviderNoResolverIPsReturnsUnavailable(t *testing.T) {
	provider := NewLocalProvider(
		WithLocalResolverDiscovery(func(context.Context) ([]string, error) { return nil, nil }),
		WithLocalPublicResolverQuery(func(context.Context, string) []map[string]interface{} {
			return []map[string]interface{}{{"resolver": "8.8.8.8:53", "answers": []string{"93.184.216.34"}}}
		}),
	)

	obs, err := provider.Observe(context.Background())
	if err == nil {
		t.Fatalf("expected provider unavailable error, got observation %+v", obs)
	}
}
