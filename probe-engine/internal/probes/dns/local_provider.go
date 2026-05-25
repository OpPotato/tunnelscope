package dns

import (
	"context"
	"fmt"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

const localProviderName = "local"

type LocalProvider struct{}

func NewLocalProvider() *LocalProvider { return &LocalProvider{} }

func (p *LocalProvider) Name() string { return localProviderName }

func (p *LocalProvider) Observe(ctx context.Context) (*DNSLeakObservation, error) {
	probe := &Probe{}
	resolverIPs, resolverErr := probe.discoverResolvers(ctx)
	publicResults := probe.queryPublicResolvers(ctx, "example.com")

	raw := map[string]interface{}{
		"system_resolvers":        resolverIPs,
		"public_resolver_results": publicResults,
	}
	if resolverErr != nil {
		raw["system_resolver_error"] = resolverErr.Error()
	}

	if len(resolverIPs) == 0 && len(publicResults) == 0 {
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
		ConfidenceBasis:  "System resolver configuration and direct DNS queries provide a local heuristic only.",
		Caveats:          []string{"Local resolver configuration may show a stub or router rather than the externally visible recursive resolver."},
	}, nil
}
