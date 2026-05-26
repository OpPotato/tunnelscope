package dns

import (
	"context"
	"fmt"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

const localProviderName = "local"

type resolverDiscoveryFunc func(context.Context) ([]string, error)
type publicResolverQueryFunc func(context.Context, string) []map[string]interface{}

type LocalProvider struct {
	discoverResolvers    resolverDiscoveryFunc
	queryPublicResolvers publicResolverQueryFunc
	queryPublicEnabled   bool
}

type LocalProviderOption func(*LocalProvider)

func NewLocalProvider(opts ...LocalProviderOption) *LocalProvider {
	probe := &Probe{}
	p := &LocalProvider{
		discoverResolvers:    probe.discoverResolvers,
		queryPublicResolvers: probe.queryPublicResolvers,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func WithLocalResolverDiscovery(discover resolverDiscoveryFunc) LocalProviderOption {
	return func(p *LocalProvider) {
		p.discoverResolvers = discover
	}
}

func WithLocalPublicResolverQuery(query publicResolverQueryFunc) LocalProviderOption {
	return func(p *LocalProvider) {
		p.queryPublicResolvers = query
	}
}

func WithLocalPublicResolverQueryEnabled(enabled bool) LocalProviderOption {
	return func(p *LocalProvider) {
		p.queryPublicEnabled = enabled
	}
}

func (p *LocalProvider) Name() string { return localProviderName }

func (p *LocalProvider) Observe(ctx context.Context) (*DNSLeakObservation, error) {
	resolverIPs, resolverErr := p.discoverResolvers(ctx)

	raw := map[string]interface{}{
		"system_resolvers": resolverIPs,
	}
	if p.queryPublicEnabled && p.queryPublicResolvers != nil {
		raw["public_resolver_results"] = p.queryPublicResolvers(ctx, "example.com")
	}
	if resolverErr != nil {
		raw["system_resolver_error"] = resolverErr.Error()
	}

	if len(resolverIPs) == 0 {
		if resolverErr != nil {
			return nil, fmt.Errorf("%w: %v", errProviderUnavailable, resolverErr)
		}
		return nil, errProviderUnavailable
	}

	return &DNSLeakObservation{
		Provider:         p.Name(),
		ResolverIPs:      resolverIPs,
		Raw:              raw,
		ObservationLevel: types.ObservationSuspectedLocal,
		Source:           types.SourceLocalHeuristic,
		ConfidenceBasis:  "System resolver configuration provides a local heuristic only.",
		Caveats:          []string{"Local resolver configuration may show a stub or router rather than the externally visible recursive resolver."},
	}, nil
}
