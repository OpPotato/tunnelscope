package correlation

import (
	"fmt"
	"net"
	"sort"

	"github.com/tunnelscope/probe-engine/pkg/types"
)

func DefaultRules() []Rule {
	return []Rule{
		{
			Name:    "webrtc_public_ip_differs_from_external_ip",
			Matcher: webRTCLeakFindings,
		},
		{
			Name:    "browser_timezone_differs_from_ip_timezone",
			Matcher: browserTimezoneMismatchFindings,
		},
		{
			Name:    "confirmed_dns_resolvers_observed",
			Matcher: confirmedDNSResolverFindings,
		},
		{
			Name:    "vpn_detected_from_route",
			Matcher: vpnDetectedFindings,
		},
	}
}

func webRTCLeakFindings(evidence []types.Evidence) []types.Finding {
	comparison := supportingWebRTCComparison(evidence)
	if len(comparison.externalIPs) == 0 || len(comparison.differingCandidateIPs) == 0 {
		return nil
	}

	confidence := webRTCLeakConfidence(comparison.evidence)
	severity := types.SeverityWarning
	if confidence >= 0.9 {
		severity = types.SeverityCritical
	}

	return []types.Finding{{
		ID:              "finding-webrtc-public-ip-mismatch",
		Category:        types.CategoryWebRTCLeak,
		Severity:        severity,
		Confidence:      confidence,
		Title:           "WebRTC public candidate differs from external IP",
		Explanation:     fmt.Sprintf("WebRTC exposed public candidate IP(s) %s while external IP evidence observed %s.", joinStrings(comparison.differingCandidateIPs), joinStrings(comparison.externalIPs)),
		EvidenceIDs:     idsForEvidence(comparison.evidence),
		ConfidenceBasis: "Compares browser-observed WebRTC public ICE candidates with network-observed external IP evidence; a differing public candidate is an explicit cross-signal mismatch.",
	}}
}

func browserTimezoneMismatchFindings(evidence []types.Evidence) []types.Finding {
	browserTZ := browserTimezone(evidence)
	ipTZ := ipTimezone(evidence)
	if browserTZ == "" || ipTZ == "" || browserTZ == ipTZ {
		return nil
	}

	return []types.Finding{{
		ID:              "finding-browser-timezone-mismatch",
		Category:        types.CategoryBrowserFingerprint,
		Severity:        types.SeverityWarning,
		Confidence:      0.6,
		Title:           "Browser timezone differs from IP timezone",
		Explanation:     fmt.Sprintf("Browser timezone %q differs from external IP timezone %q.", browserTZ, ipTZ),
		EvidenceIDs:     idsForSubjects(evidence, types.SubjectBrowserFingerprint, types.SubjectExternalIP),
		ConfidenceBasis: "Compares browser fingerprint timezone to timezone metadata reported with external IP evidence.",
	}}
}

func confirmedDNSResolverFindings(evidence []types.Evidence) []types.Finding {
	resolvers := confirmedDNSResolvers(evidence)
	if len(resolvers) == 0 {
		return nil
	}

	return []types.Finding{{
		ID:              "finding-confirmed-dns-resolvers",
		Category:        types.CategoryDNSLeak,
		Severity:        types.SeverityInfo,
		Confidence:      0.75,
		Title:           "DNS resolver externally observed",
		Explanation:     fmt.Sprintf("External DNS observation reported resolver IP(s) %s. No leak is inferred without an expected resolver or VPN context to compare against.", joinStrings(resolvers)),
		EvidenceIDs:     idsForSubjects(evidence, types.SubjectDNSResolver),
		ConfidenceBasis: "Confirmed external DNS resolver evidence is reported as an observed signal only; leak classification requires a mismatch against expected resolver context.",
	}}
}

func vpnDetectedFindings(evidence []types.Evidence) []types.Finding {
	for _, ev := range evidence {
		if ev.ProbeType != types.ProbeRoute && ev.Subject != types.SubjectRoute {
			continue
		}
		if !boolValue(ev.Data, "vpn_likely") {
			continue
		}

		return []types.Finding{{
			ID:              "finding-vpn-detected",
			Category:        types.CategoryVPNDetected,
			Severity:        types.SeverityInfo,
			Confidence:      0.8,
			Title:           "VPN likely detected",
			Explanation:     "VPN-like route or interface evidence was detected. This is context for interpreting leaks, not itself a leak.",
			EvidenceIDs:     []string{ev.ID},
			ConfidenceBasis: "Route evidence explicitly marked vpn_likely based on local interface or route heuristics.",
		}}
	}
	return nil
}

func externalIPs(evidence []types.Evidence) []string {
	values := make([]string, 0)
	for _, ev := range evidence {
		values = append(values, externalIPsForEvidence(ev)...)
	}
	return uniquePublicIPs(values)
}

func publicWebRTCIps(evidence []types.Evidence) []string {
	values := make([]string, 0)
	for _, ev := range evidence {
		values = append(values, publicWebRTCIpsForEvidence(ev)...)
	}
	return uniquePublicIPs(values)
}

func confirmedDNSResolvers(evidence []types.Evidence) []string {
	values := make([]string, 0)
	for _, ev := range evidence {
		if ev.ProbeType != types.ProbeDNS && ev.Subject != types.SubjectDNSResolver {
			continue
		}
		if ev.ObservationLevel != types.ObservationConfirmedExternal {
			continue
		}
		values = append(values, stringSliceField(ev.Data, "resolver_ips")...)
	}
	return uniquePublicIPs(values)
}

func browserTimezone(evidence []types.Evidence) string {
	for _, ev := range evidence {
		if ev.ObservationLevel == types.ObservationNotTested {
			continue
		}
		if ev.ProbeType != types.ProbeBrowser && ev.Subject != types.SubjectBrowserFingerprint {
			continue
		}
		if value := stringField(ev.Data, "timezone"); value != "" {
			return value
		}
	}
	return ""
}

func ipTimezone(evidence []types.Evidence) string {
	for _, ev := range evidence {
		if ev.ObservationLevel == types.ObservationNotTested {
			continue
		}
		if ev.ProbeType != types.ProbeIP && ev.Subject != types.SubjectExternalIP {
			continue
		}
		if value := stringField(ev.Data, "timezone"); value != "" {
			return value
		}
	}
	return ""
}

func webRTCLeakConfidence(evidence []types.Evidence) float64 {
	confidence := 0.75
	for _, ev := range evidence {
		switch ev.ObservationLevel {
		case types.ObservationConfirmedExternal:
			confidence += 0.1
		case types.ObservationBrowserSignal, types.ObservationNetworkSignal:
			confidence += 0.05
		}
	}
	if confidence > 0.95 {
		return 0.95
	}
	return confidence
}

type webRTCComparison struct {
	externalIPs           []string
	differingCandidateIPs []string
	evidence              []types.Evidence
}

func supportingWebRTCComparison(evidence []types.Evidence) webRTCComparison {
	external := make([]string, 0)
	supportingEvidence := make([]types.Evidence, 0)
	for _, ev := range evidence {
		ips := externalIPsForEvidence(ev)
		if len(ips) == 0 {
			continue
		}
		external = append(external, ips...)
		supportingEvidence = append(supportingEvidence, ev)
	}
	external = uniquePublicIPs(external)
	if len(external) == 0 {
		return webRTCComparison{}
	}

	externalSet := setFrom(external)
	differing := make([]string, 0)
	for _, ev := range evidence {
		candidates := publicWebRTCIpsForEvidence(ev)
		if len(candidates) == 0 {
			continue
		}

		evDiffering := make([]string, 0, len(candidates))
		for _, candidate := range candidates {
			if _, ok := externalSet[candidate]; !ok {
				evDiffering = append(evDiffering, candidate)
			}
		}
		if len(evDiffering) == 0 {
			continue
		}

		differing = append(differing, evDiffering...)
		supportingEvidence = append(supportingEvidence, ev)
	}

	return webRTCComparison{
		externalIPs:           external,
		differingCandidateIPs: uniquePublicIPs(differing),
		evidence:              supportingEvidence,
	}
}

func externalIPsForEvidence(ev types.Evidence) []string {
	if ev.ObservationLevel == types.ObservationNotTested {
		return nil
	}
	if ev.ProbeType != types.ProbeIP && ev.Subject != types.SubjectExternalIP {
		return nil
	}

	return uniquePublicIPs([]string{
		stringField(ev.Data, "ip"),
		stringField(ev.Data, "query"),
		stringField(ev.Data, "external_ip"),
	})
}

func publicWebRTCIpsForEvidence(ev types.Evidence) []string {
	if ev.ObservationLevel == types.ObservationNotTested {
		return nil
	}
	if ev.ProbeType != types.ProbeWebRTC && ev.Subject != types.SubjectWebRTCICE {
		return nil
	}
	return uniquePublicIPs(stringSliceField(ev.Data, "public_candidate_ips"))
}

func idsForSubjects(evidence []types.Evidence, subjects ...types.EvidenceSubject) []string {
	wanted := make(map[types.EvidenceSubject]struct{}, len(subjects))
	for _, subject := range subjects {
		wanted[subject] = struct{}{}
	}

	ids := make([]string, 0, len(evidence))
	for _, ev := range evidence {
		if _, ok := wanted[ev.Subject]; ok && ev.ID != "" {
			ids = append(ids, ev.ID)
		}
	}
	return ids
}

func idsForEvidence(evidence []types.Evidence) []string {
	ids := make([]string, 0, len(evidence))
	for _, ev := range evidence {
		if ev.ID != "" {
			ids = append(ids, ev.ID)
		}
	}
	return ids
}

func stringField(data map[string]interface{}, key string) string {
	if data == nil {
		return ""
	}
	value, ok := data[key].(string)
	if !ok {
		return ""
	}
	return value
}

func stringSliceField(data map[string]interface{}, key string) []string {
	if data == nil {
		return nil
	}

	switch values := data[key].(type) {
	case []string:
		return values
	case []interface{}:
		result := make([]string, 0, len(values))
		for _, value := range values {
			if s, ok := value.(string); ok {
				result = append(result, s)
			}
		}
		return result
	default:
		return nil
	}
}

func boolValue(data map[string]interface{}, key string) bool {
	if data == nil {
		return false
	}
	value, ok := data[key].(bool)
	return ok && value
}

func uniquePublicIPs(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || !isPublicIP(value) {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func isPublicIP(value string) bool {
	ip := net.ParseIP(value)
	if ip == nil {
		return false
	}
	return !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast()
}

func setFrom(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}
	return result
}

func joinStrings(values []string) string {
	if len(values) == 0 {
		return "(none)"
	}
	if len(values) == 1 {
		return values[0]
	}
	return fmt.Sprintf("%v", values)
}
