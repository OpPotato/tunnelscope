package correlation

import (
	"fmt"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func DefaultRules() []Rule {
	return []Rule{
		{
			Name: "dns_leak",
			Matcher: func(e types.Evidence) (types.Finding, bool) {
				if e.ProbeType != types.ProbeDNS {
					return types.Finding{}, false
				}
				resolvers, ok := e.Data["system_resolvers"].([]string)
				if !ok {
					return types.Finding{}, false
				}
				// Multiple resolvers could indicate a DNS leak
				if len(resolvers) > 1 {
					return types.Finding{
						ID:          fmt.Sprintf("finding-dns-%d", time.Now().UnixNano()),
						Category:    types.CategoryDNSLeak,
						Severity:    types.SeverityWarning,
						Confidence:  0.7,
						Title:       "Multiple DNS resolvers detected",
						Explanation: fmt.Sprintf("Detected %d system resolvers. This could indicate split-DNS configuration.", len(resolvers)),
					}, true
				}
				return types.Finding{}, false
			},
		},
		{
			Name: "ip_mismatch",
			Matcher: func(e types.Evidence) (types.Finding, bool) {
				if e.ProbeType != types.ProbeIP {
					return types.Finding{}, false
				}
				return types.Finding{
					ID:          fmt.Sprintf("finding-ip-%d", time.Now().UnixNano()),
					Category:    types.CategoryIPMismatch,
					Severity:    types.SeverityInfo,
					Confidence:  0.5,
					Title:       "IP address detected",
					Explanation: "External IP address was successfully retrieved.",
				}, true
			},
		},
		{
			Name: "vpn_detected",
			Matcher: func(e types.Evidence) (types.Finding, bool) {
				if e.ProbeType != types.ProbeRoute {
					return types.Finding{}, false
				}
				vpnLikely, ok := e.Data["vpn_likely"].(bool)
				if !ok || !vpnLikely {
					return types.Finding{}, false
				}
				return types.Finding{
					ID:          fmt.Sprintf("finding-vpn-%d", time.Now().UnixNano()),
					Category:    types.CategoryVPNDetected,
					Severity:    types.SeverityInfo,
					Confidence:  0.8,
					Title:       "VPN likely detected",
					Explanation: "VPN-like network interfaces were detected on the system.",
				}, true
			},
		},
	}
}
