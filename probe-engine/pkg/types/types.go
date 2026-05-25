package types

import "time"

type ProbeType string

const (
	ProbeDNS     ProbeType = "dns"
	ProbeIP      ProbeType = "ip"
	ProbeRoute   ProbeType = "route"
	ProbeQUIC    ProbeType = "quic"
	ProbeWebRTC  ProbeType = "webrtc"
	ProbeBrowser ProbeType = "browser"
)

type Evidence struct {
	ID        string                 `json:"id"`
	ProbeType ProbeType              `json:"probe_type"`
	Timestamp time.Time              `json:"timestamp"`
	Data      map[string]interface{} `json:"data"`
	Metadata  map[string]string      `json:"metadata"`
}

type FindingCategory string

const (
	CategoryDNSLeak            FindingCategory = "dns_leak"
	CategoryIPMismatch         FindingCategory = "ip_mismatch"
	CategoryWebRTCLeak         FindingCategory = "webrtc_leak"
	CategoryRouteIssue         FindingCategory = "route_issue"
	CategoryBrowserFingerprint FindingCategory = "browser_fingerprint"
	CategoryQUICPath           FindingCategory = "quic_path"
	CategoryVPNDetected        FindingCategory = "vpn_detected"
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

type Finding struct {
	ID            string          `json:"id"`
	Category      FindingCategory `json:"category"`
	Severity      Severity        `json:"severity"`
	Confidence    float64         `json:"confidence"`
	Title         string          `json:"title"`
	Explanation   string          `json:"explanation"`
	EvidenceIDs   []string        `json:"evidence_ids"`
	CorrelatedIDs []string        `json:"correlated_ids"`
}

type RiskLevel string

const (
	RiskLow      RiskLevel = "low"
	RiskMedium   RiskLevel = "medium"
	RiskHigh     RiskLevel = "high"
	RiskCritical RiskLevel = "critical"
)

type Summary struct {
	OverallRisk   RiskLevel `json:"overall_risk"`
	LeakCount     int       `json:"leak_count"`
	MismatchCount int       `json:"mismatch_count"`
	VPNLikely     bool      `json:"vpn_likely"`
}

type ScanConfig struct {
	Probes              []ProbeType `json:"probes"`
	IncludeBrowserTests bool        `json:"include_browser_tests"`
	IncludeWebRTCTests  bool        `json:"include_webrtc_tests"`
	ChromePath          string      `json:"chrome_path"`
}

type DiagnosticReport struct {
	ID        string     `json:"id"`
	Timestamp time.Time  `json:"timestamp"`
	Config    ScanConfig `json:"config"`
	Summary   Summary    `json:"summary"`
	Findings  []Finding  `json:"findings"`
	Evidence  []Evidence `json:"evidence"`
}

type ProbeStatus string

const (
	StatusStarted   ProbeStatus = "started"
	StatusCompleted ProbeStatus = "completed"
	StatusFailed    ProbeStatus = "failed"
)

type ScanEvent struct {
	ProbeID  string      `json:"probe_id"`
	Type     ProbeType   `json:"type"`
	Status   ProbeStatus `json:"status"`
	Evidence *Evidence   `json:"evidence,omitempty"`
	Error    string      `json:"error,omitempty"`
	Progress float64     `json:"progress"`
}
