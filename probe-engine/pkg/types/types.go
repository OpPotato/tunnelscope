package types

import (
	"encoding/json"
	"time"
)

type ProbeType string

const (
	ProbeDNS     ProbeType = "dns"
	ProbeIP      ProbeType = "ip"
	ProbeRoute   ProbeType = "route"
	ProbeQUIC    ProbeType = "quic"
	ProbeWebRTC  ProbeType = "webrtc"
	ProbeBrowser ProbeType = "browser"
)

type EvidenceSource string

const (
	SourceSystem         EvidenceSource = "system"
	SourceChrome         EvidenceSource = "chrome"
	SourceWebKit         EvidenceSource = "webkit"
	SourceIPAPI          EvidenceSource = "ip_api"
	SourceBashWS         EvidenceSource = "bash_ws"
	SourceLocalHeuristic EvidenceSource = "local_heuristic"
)

type ObservationLevel string

const (
	ObservationConfirmedExternal ObservationLevel = "confirmed_external_observation"
	ObservationBrowserSignal     ObservationLevel = "observed_browser_signal"
	ObservationNetworkSignal     ObservationLevel = "observed_network_signal"
	ObservationSuspectedLocal    ObservationLevel = "suspected_local_heuristic"
	ObservationNotTested         ObservationLevel = "not_tested"
)

type EvidenceSubject string

const (
	SubjectDNSResolver        EvidenceSubject = "dns_resolver"
	SubjectExternalIP         EvidenceSubject = "external_ip"
	SubjectRoute              EvidenceSubject = "route"
	SubjectBrowserFingerprint EvidenceSubject = "browser_fingerprint"
	SubjectWebRTCICE          EvidenceSubject = "webrtc_ice"
	SubjectQUICConnectivity   EvidenceSubject = "quic_connectivity"
	SubjectQUICPath           EvidenceSubject = "quic_path"
)

type Evidence struct {
	ID               string                 `json:"id"`
	ProbeType        ProbeType              `json:"probe_type"`
	Timestamp        time.Time              `json:"timestamp"`
	Source           EvidenceSource         `json:"source"`
	ObservationLevel ObservationLevel       `json:"observation_level"`
	Subject          EvidenceSubject        `json:"subject"`
	Summary          string                 `json:"summary"`
	Data             map[string]interface{} `json:"data_json"`
	Metadata         map[string]string      `json:"metadata"`
}

type ResultStatus string

const (
	ResultCompleted ResultStatus = "completed"
	ResultFailed    ResultStatus = "failed"
	ResultSkipped   ResultStatus = "skipped"
	ResultDegraded  ResultStatus = "degraded"
)

type ProbeResult struct {
	ProbeType   ProbeType    `json:"probe_type"`
	Status      ResultStatus `json:"status"`
	Provider    string       `json:"provider,omitempty"`
	StartedAt   time.Time    `json:"started_at"`
	CompletedAt time.Time    `json:"completed_at"`
	DurationMS  int64        `json:"duration_ms"`
	Evidence    []Evidence   `json:"evidence"`
	Warnings    []string     `json:"warnings,omitempty"`
	Error       string       `json:"error,omitempty"`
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
	ID              string          `json:"id"`
	Category        FindingCategory `json:"category"`
	Severity        Severity        `json:"severity"`
	Confidence      float64         `json:"confidence"`
	Title           string          `json:"title"`
	Explanation     string          `json:"explanation"`
	EvidenceIDs     []string        `json:"evidence_ids"`
	CorrelatedIDs   []string        `json:"correlated_ids"`
	ConfidenceBasis string          `json:"confidence_basis"`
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
	Probes                      []ProbeType   `json:"probes"`
	IncludeBrowserTests         bool          `json:"include_browser_tests"`
	IncludeWebRTCTests          bool          `json:"include_webrtc_tests"`
	ChromePath                  string        `json:"chrome_path"`
	DNSProvider                 string        `json:"dns_provider"`
	ExternalProvidersEnabled    bool          `json:"external_providers_enabled"`
	LocalFallbackEnabled        bool          `json:"local_fallback_enabled"`
	ExternalProvidersConfigured bool          `json:"-"`
	LocalFallbackConfigured     bool          `json:"-"`
	IncludeWebKitTests          bool          `json:"include_webkit_tests"`
	ProbeTimeout                time.Duration `json:"probe_timeout_seconds"`
	TotalTimeout                time.Duration `json:"total_timeout_seconds"`
}

func (c ScanConfig) WithDefaults() ScanConfig {
	if !c.ExternalProvidersConfigured {
		c.ExternalProvidersEnabled = true
	}
	if !c.LocalFallbackConfigured {
		c.LocalFallbackEnabled = true
	}
	return c
}

type scanConfigJSON struct {
	Probes                   []ProbeType `json:"probes"`
	IncludeBrowserTests      bool        `json:"include_browser_tests"`
	IncludeWebRTCTests       bool        `json:"include_webrtc_tests"`
	ChromePath               string      `json:"chrome_path"`
	DNSProvider              string      `json:"dns_provider"`
	ExternalProvidersEnabled *bool       `json:"external_providers_enabled,omitempty"`
	LocalFallbackEnabled     *bool       `json:"local_fallback_enabled,omitempty"`
	IncludeWebKitTests       bool        `json:"include_webkit_tests"`
	ProbeTimeoutSeconds      int64       `json:"probe_timeout_seconds"`
	TotalTimeoutSeconds      int64       `json:"total_timeout_seconds"`
}

func (c ScanConfig) MarshalJSON() ([]byte, error) {
	var externalProvidersEnabled *bool
	if c.ExternalProvidersConfigured {
		externalProvidersEnabled = &c.ExternalProvidersEnabled
	}
	var localFallbackEnabled *bool
	if c.LocalFallbackConfigured {
		localFallbackEnabled = &c.LocalFallbackEnabled
	}

	return json.Marshal(scanConfigJSON{
		Probes:                   c.Probes,
		IncludeBrowserTests:      c.IncludeBrowserTests,
		IncludeWebRTCTests:       c.IncludeWebRTCTests,
		ChromePath:               c.ChromePath,
		DNSProvider:              c.DNSProvider,
		ExternalProvidersEnabled: externalProvidersEnabled,
		LocalFallbackEnabled:     localFallbackEnabled,
		IncludeWebKitTests:       c.IncludeWebKitTests,
		ProbeTimeoutSeconds:      int64(c.ProbeTimeout / time.Second),
		TotalTimeoutSeconds:      int64(c.TotalTimeout / time.Second),
	})
}

func (c *ScanConfig) UnmarshalJSON(data []byte) error {
	var payload scanConfigJSON
	if err := json.Unmarshal(data, &payload); err != nil {
		return err
	}

	c.Probes = payload.Probes
	c.IncludeBrowserTests = payload.IncludeBrowserTests
	c.IncludeWebRTCTests = payload.IncludeWebRTCTests
	c.ChromePath = payload.ChromePath
	c.DNSProvider = payload.DNSProvider
	c.ExternalProvidersConfigured = payload.ExternalProvidersEnabled != nil
	if c.ExternalProvidersConfigured {
		c.ExternalProvidersEnabled = *payload.ExternalProvidersEnabled
	}
	c.LocalFallbackConfigured = payload.LocalFallbackEnabled != nil
	if c.LocalFallbackConfigured {
		c.LocalFallbackEnabled = *payload.LocalFallbackEnabled
	}
	c.IncludeWebKitTests = payload.IncludeWebKitTests
	c.ProbeTimeout = time.Duration(payload.ProbeTimeoutSeconds) * time.Second
	c.TotalTimeout = time.Duration(payload.TotalTimeoutSeconds) * time.Second

	return nil
}

type DiagnosticReport struct {
	ID              string        `json:"report_id"`
	Timestamp       time.Time     `json:"timestamp"`
	Config          ScanConfig    `json:"config"`
	Summary         Summary       `json:"summary"`
	Findings        []Finding     `json:"findings"`
	Evidence        []Evidence    `json:"evidence"`
	ProbeResults    []ProbeResult `json:"probe_results"`
	ObservedSignals []Evidence    `json:"observed_signals"`
	Limitations     []string      `json:"limitations,omitempty"`
	RawJSON         string        `json:"raw_json"`
}

type ProbeStatus string

const (
	StatusStarted   ProbeStatus = "started"
	StatusCompleted ProbeStatus = "completed"
	StatusFailed    ProbeStatus = "failed"
)

type ScanEventType string

const (
	EventScanStarted    ScanEventType = "scan_started"
	EventProbeStarted   ScanEventType = "probe_started"
	EventProbeCompleted ScanEventType = "probe_completed"
	EventProbeFailed    ScanEventType = "probe_failed"
	EventProbeSkipped   ScanEventType = "probe_skipped"
	EventProbeDegraded  ScanEventType = "probe_degraded"
	EventScanCompleted  ScanEventType = "scan_completed"
	EventScanCancelled  ScanEventType = "scan_cancelled"
)

type ScanEvent struct {
	EventType ScanEventType     `json:"event_type"`
	ProbeID   string            `json:"probe_id"`
	Type      ProbeType         `json:"type"`
	Status    ProbeStatus       `json:"status"`
	Evidence  *Evidence         `json:"evidence,omitempty"`
	Result    *ProbeResult      `json:"result,omitempty"`
	Report    *DiagnosticReport `json:"report,omitempty"`
	Error     string            `json:"error,omitempty"`
	Progress  float64           `json:"progress"`
}
