package route

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

const probeName = types.ProbeRoute

type Probe struct{}

func NewProbe() *Probe {
	return &Probe{}
}

func (p *Probe) Name() types.ProbeType {
	return probeName
}

func (p *Probe) Run(ctx context.Context) (*types.Evidence, error) {
	data := make(map[string]interface{})

	// List interfaces
	interfaces, err := net.Interfaces()
	if err == nil {
		var ifaceList []map[string]interface{}
		var vpnLikely bool
		for _, iface := range interfaces {
			isVPN := isVPNInterface(iface.Name)
			if isVPN {
				vpnLikely = true
			}
			ifaceList = append(ifaceList, map[string]interface{}{
				"name":    iface.Name,
				"index":   iface.Index,
				"flags":   iface.Flags.String(),
				"vpn_likely": isVPN,
			})
		}
		data["interfaces"] = ifaceList
		data["vpn_likely"] = vpnLikely
	}

	// Get routing table
	routes := p.getRoutingTable(ctx)
	if len(routes) > 0 {
		data["routes"] = routes
	}

	// Find default route
	defaultRoute := findDefaultRoute(routes)
	if defaultRoute != nil {
		data["default_route"] = defaultRoute
	}

	evidence := &types.Evidence{
		ID:        fmt.Sprintf("%s-%d", probeName, time.Now().UnixNano()),
		ProbeType: probeName,
		Timestamp: time.Now(),
		Data:      data,
	}

	return evidence, nil
}

func isVPNInterface(name string) bool {
	lower := strings.ToLower(name)
	vpnPatterns := []string{"utun", "tun", "tap", "ppp", "pptp", "ipsec", "vpn"}
	for _, pattern := range vpnPatterns {
		if strings.Contains(lower, pattern) {
			return true
		}
	}
	return false
}

func (p *Probe) getRoutingTable(ctx context.Context) []map[string]interface{} {
	cmd := exec.CommandContext(ctx, "netstat", "-rn")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return parseNetstatOutput(string(out))
}

func parseNetstatOutput(output string) []map[string]interface{} {
	var routes []map[string]interface{}
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Routing tables") || strings.HasPrefix(line, "Internet:") ||
			strings.HasPrefix(line, "Destination") || strings.HasPrefix(line, "=") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 3 {
			route := map[string]interface{}{
				"destination": fields[0],
				"gateway":     fields[1],
				"flags":       fields[2],
			}
			if len(fields) >= 4 {
				if refs, err := strconv.Atoi(fields[3]); err == nil {
					route["refs"] = refs
				}
			}
			if len(fields) >= 5 {
				if use, err := strconv.Atoi(fields[4]); err == nil {
					route["use"] = use
				}
			}
			if len(fields) >= 6 {
				route["interface"] = fields[5]
			}
			routes = append(routes, route)
		}
	}
	return routes
}

func findDefaultRoute(routes []map[string]interface{}) map[string]interface{} {
	for _, route := range routes {
		if dest, ok := route["destination"].(string); ok {
			if dest == "default" || dest == "0.0.0.0" || dest == "::/0" {
				return route
			}
		}
	}
	return nil
}
