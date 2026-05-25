package correlation

import (
	"github.com/tunnelscope/probe-engine/pkg/types"
)

// Rule represents a correlation rule
 type Rule struct {
	 Name    string
	 Matcher func(e types.Evidence) (types.Finding, bool)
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
	 allEvidenceIDs := make([]string, len(evidence))
	 for i, ev := range evidence {
		 if ev.ID != "" {
			 allEvidenceIDs[i] = ev.ID
			 for _, rule := range e.rules {
				 if finding, matched := rule.Matcher(ev); matched {
					 finding.EvidenceIDs = append(finding.EvidenceIDs, ev.ID)
					 findings = append(findings, finding)
					 break
				 }
			 }
		 }
	 }

	 // Cross-correlate findings
	 correlated := make(map[string]bool)
	 for i := range findings {
		 for j := range findings {
			 if i != j {
				 // Check if evidence IDs overlap
				 for _, idI := range findings[i].EvidenceIDs {
					 for _, idJ := range findings[j].EvidenceIDs {
						 if idI == idJ {
							 if !correlated[findings[i].ID] {
								 findings[i].CorrelatedIDs = append(findings[i].CorrelatedIDs, findings[j].ID)
							 }
							 if !correlated[findings[j].ID] {
								 findings[j].CorrelatedIDs = append(findings[j].CorrelatedIDs, findings[i].ID)
							 }
						 }
					 }
				 }
			 }
		 }
	 }

	 return findings
 }

 func (e *Engine) AddRule(rule Rule) {
	 e.rules = append(e.rules, rule)
 }
