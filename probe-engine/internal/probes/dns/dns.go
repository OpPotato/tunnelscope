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

type Probe struct{}

func NewProbe() *Probe {
	return &Probe{}
}

func (p *Probe) Name() types.ProbeType {
	return probeName
}

func (p *Probe) Run(ctx context.Context) (*types.Evidence, error) {
	data := make(map[string]interface{})

	// Get system resolvers via scutil
	resolvers, err := p.discoverResolvers(ctx)
	if err == nil {
		data["system_resolvers"] = resolvers
	}

	// Query public resolver for A records
	publicResults := p.queryPublicResolvers(ctx, "example.com")
	if len(publicResults) > 0 {
		data["public_resolver_results"] = publicResults
	}

	evidence := &types.Evidence{
		ID:        fmt.Sprintf("%s-%d", probeName, time.Now().UnixNano()),
		ProbeType: probeName,
		Timestamp: time.Now(),
		Data:      data,
	}

	return evidence, nil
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
