package dns

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/tunnelscope/probe-engine/pkg/types"
)

const probeName = types.ProbeDNS

type Probe struct {
	providers           []DNSLeakProvider
	providersConfigured bool
}

type ProbeOption func(*Probe)

func NewProbe(opts ...ProbeOption) *Probe {
	p := &Probe{}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func WithProviders(providers ...DNSLeakProvider) ProbeOption {
	return func(p *Probe) {
		p.providers = append([]DNSLeakProvider(nil), providers...)
		p.providersConfigured = true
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
	}

	providers := p.providers
	if !p.providersConfigured {
		providers = []DNSLeakProvider{NewIPAPIProvider(), NewLocalProvider()}
	}
	if len(providers) == 0 {
		result.Status = types.ResultSkipped
		result.Warnings = []string{"DNS providers disabled by scan configuration"}
		completeResult(&result, started)
		return result
	}

	warnings := make([]string, 0)
	for i, provider := range providers {
		if provider == nil {
			warnings = append(warnings, "nil dns leak provider ignored")
			continue
		}

		obs, err := provider.Observe(ctx)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s provider failed: %v", provider.Name(), err))
			continue
		}
		if obs == nil {
			warnings = append(warnings, fmt.Sprintf("%s provider returned no observation", provider.Name()))
			continue
		}

		result.Status = types.ResultCompleted
		if i > 0 || len(warnings) > 0 {
			result.Status = types.ResultDegraded
		}
		result.Provider = obs.Provider
		if result.Provider == "" {
			result.Provider = provider.Name()
		}
		result.Evidence = []types.Evidence{observationEvidence(obs)}
		result.Warnings = warnings
		completeResult(&result, started)
		return result
	}

	result.Status = types.ResultFailed
	result.Warnings = warnings
	if len(warnings) > 0 {
		result.Error = warnings[len(warnings)-1]
	} else {
		result.Error = errProviderUnavailable.Error()
	}
	completeResult(&result, started)
	return result
}

func observationEvidence(obs *DNSLeakObservation) types.Evidence {
	provider := obs.Provider
	if provider == "" {
		provider = "unknown"
	}

	source := obs.Source
	if source == "" {
		source = types.SourceLocalHeuristic
	}
	observationLevel := obs.ObservationLevel
	if observationLevel == "" {
		observationLevel = types.ObservationNotTested
	}

	summary := fmt.Sprintf("DNS resolver observed via %s: %s", provider, strings.Join(obs.ResolverIPs, ", "))

	data := map[string]interface{}{
		"resolver_ips": obs.ResolverIPs,
		"raw":          obs.Raw,
		"test_id":      obs.TestID,
	}
	if obs.ConfidenceBasis != "" {
		data["confidence_basis"] = obs.ConfidenceBasis
	}
	if len(obs.Caveats) > 0 {
		data["caveats"] = obs.Caveats
	}

	return types.Evidence{
		ID:               fmt.Sprintf("%s-%s-%d", probeName, provider, time.Now().UnixNano()),
		ProbeType:        probeName,
		Timestamp:        time.Now(),
		Source:           source,
		ObservationLevel: observationLevel,
		Subject:          types.SubjectDNSResolver,
		Summary:          summary,
		Data:             data,
		Metadata: map[string]string{
			"provider": provider,
		},
	}
}

func completeResult(result *types.ProbeResult, started time.Time) {
	completed := time.Now()
	result.CompletedAt = completed
	result.DurationMS = completed.Sub(started).Milliseconds()
}

func (p *Probe) discoverResolvers(ctx context.Context) ([]string, error) {
	cmd := exec.CommandContext(ctx, "scutil", "--dns")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return parseScutilOutput(string(out)), nil
}

func parseScutilOutput(output string) []string {
	var resolvers []string
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "nameserver") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				ip := strings.TrimSpace(parts[1])
				if ip != "" {
					resolvers = append(resolvers, ip)
				}
			}
		} else {
			// Also match patterns like "  nameserver[0] : 192.168.1.1"
			re := regexp.MustCompile(`nameserver\[?\d*\]?\s*:\s*(\S+)`)
			matches := re.FindStringSubmatch(line)
			if len(matches) > 1 {
				resolvers = append(resolvers, matches[1])
			}
		}
	}
	return resolvers
}

func (p *Probe) queryPublicResolvers(ctx context.Context, domain string) []map[string]interface{} {
	var results []map[string]interface{}
	publicResolvers := []string{"8.8.8.8:53", "1.1.1.1:53"}

	for _, resolver := range publicResolvers {
		result := p.queryResolver(ctx, resolver, domain)
		if result != nil {
			results = append(results, result)
		}
	}

	return results
}

func (p *Probe) queryResolver(ctx context.Context, resolver, domain string) map[string]interface{} {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)

	client := &dns.Client{Timeout: 5 * time.Second}
	r, _, err := client.ExchangeContext(ctx, msg, resolver)
	if err != nil {
		return nil
	}

	var answers []string
	for _, ans := range r.Answer {
		if a, ok := ans.(*dns.A); ok {
			answers = append(answers, a.A.String())
		}
	}

	return map[string]interface{}{
		"resolver": resolver,
		"domain":   domain,
		"answers":  answers,
	}
}
