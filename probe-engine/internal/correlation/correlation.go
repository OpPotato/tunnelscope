package correlation

import (
	"github.com/tunnelscope/probe-engine/pkg/types"
)

// Rule represents a correlation rule
type Rule struct {
	Name    string
	Matcher func(evidence []types.Evidence) []types.Finding
}

// Engine holds rules and correlates evidence
type Engine struct {
	rules []Rule
}

func NewEngine(rules []Rule) *Engine {
	if rules == nil {
		return &Engine{rules: DefaultRules()}
	}
	return &Engine{rules: rules}
}

func (e *Engine) Correlate(evidence []types.Evidence) []types.Finding {
	findings := make([]types.Finding, 0)
	for _, rule := range e.rules {
		findings = append(findings, rule.Matcher(evidence)...)
	}

	correlateFindings(findings)

	return findings
}

func (e *Engine) AddRule(rule Rule) {
	e.rules = append(e.rules, rule)
}

func correlateFindings(findings []types.Finding) {
	for i := range findings {
		for j := i + 1; j < len(findings); j++ {
			if !sharesEvidence(findings[i], findings[j]) {
				continue
			}
			findings[i].CorrelatedIDs = appendUnique(findings[i].CorrelatedIDs, findings[j].ID)
			findings[j].CorrelatedIDs = appendUnique(findings[j].CorrelatedIDs, findings[i].ID)
		}
	}
}

func sharesEvidence(a, b types.Finding) bool {
	seen := make(map[string]struct{}, len(a.EvidenceIDs))
	for _, id := range a.EvidenceIDs {
		if id != "" {
			seen[id] = struct{}{}
		}
	}
	for _, id := range b.EvidenceIDs {
		if _, ok := seen[id]; ok {
			return true
		}
	}
	return false
}

func appendUnique(values []string, value string) []string {
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}
