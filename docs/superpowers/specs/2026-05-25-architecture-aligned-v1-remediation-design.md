# TunnelScope Architecture-Aligned v1 Remediation Design

**Date:** 2026-05-25  
**Status:** Draft for review  
**Approach:** Architecture-aligned v1 via vertical slice first

---

## 1. Purpose and Product Contract

TunnelScope v1 should become a real Chrome/network diagnostic app rather than a broad anti-detect oracle. It should answer this question:

> What Chrome-visible and network-visible signals might cause a site like YouTube to suspect or detect my VPN?

TunnelScope must not claim it can definitively explain YouTube or Google decisions. Those services may use server-side and account-level signals TunnelScope cannot observe, including account region history, cookies and session history, payment country, IP reputation datasets, abuse history, and model-internal risk scoring.

### In Scope for v1

- SwiftUI app launches and owns a long-running Go probe engine subprocess.
- SwiftUI communicates with the Go engine over gRPC on a Unix domain socket.
- Real streamed scan progress and cancellation.
- Real DNS leak observation via pluggable external provider:
  - default simple provider: `ip-api` EDNS endpoint,
  - optional/dev secondary provider: `bash.ws`,
  - fallback provider: local heuristics.
- External IP, ASN, organization, and geolocation evidence.
- macOS route and interface evidence.
- Chrome/Playwright browser fingerprint evidence.
- Chrome WebRTC ICE/STUN evidence.
- QUIC/HTTP3 evidence that distinguishes connectivity from path-leak inference.
- Confidence/source labels for evidence and findings.
- UI summary, findings, compact observed-signals section, and raw JSON export/copy.
- Developer flow and packaged-app scaffolding.

### Out of Scope for v1

- Definitively explaining any specific website's VPN decision.
- Scraping YouTube, Google, streaming services, or manual leak-test websites.
- WKWebView/WebKit as a required passing probe.
- Self-hosted authoritative DNS infrastructure.
- Full IP reputation database integration.
- Browser history, cookies, account state, payment-region analysis, or user content inspection.
- Packet sniffing, NetworkExtension, system extensions, or traffic interception.

### Documentation Contract

The README and app copy must match actual behavior. In particular:

- Do not claim all data stays local when external IP/DNS providers are enabled.
- Say clearly that configured external providers are queried for DNS/IP observation.
- Document provider terms caveats, especially `ip-api` free endpoint restrictions: no commercial use, no SSL on the free endpoint, and no production support guarantees.
- Label unsupported or future probes as not tested rather than implying coverage.

---

## 2. Recommended Implementation Shape

Use a vertical-slice-first implementation strategy.

The first milestone should prove the full architecture:

SwiftUI app → Go engine subprocess → gRPC Unix socket → streaming scan events → selected probes → correlation → report → SwiftUI display/export.

After that path works, deepen each probe and risk rule. This avoids building isolated CLI-only probe code that later has to be reshaped for streaming app behavior.

Rejected alternatives:

1. **Probe accuracy first:** improves backend data quality sooner but delays proving process lifecycle, gRPC streaming, progress, cancellation, and report UI.
2. **Packaging/product first:** exposes macOS signing issues early but delays core diagnostic correctness and architecture remediation.

---

## 3. Runtime Architecture

```mermaid
flowchart TD
  SwiftUI["SwiftUI App"] --> Manager["ProbeEngineManager"]
  Manager --> Process["Go probe-engine subprocess"]
  SwiftUI --> GRPC["Swift gRPC client over Unix socket"]
  GRPC --> API["Go DiagnosticService"]
  API --> Runner["ScanRunner"]
  Runner --> Scheduler["Probe Scheduler"]
  Scheduler --> DNS["DNS Provider Probe"]
  Scheduler --> IP["IP Probe"]
  Scheduler --> Route["Route Probe"]
  Scheduler --> QUIC["QUIC Probe"]
  Scheduler --> Chrome["Chrome/Playwright Probe"]
  Scheduler --> WebRTC["Chrome WebRTC Probe"]
  Runner --> Correlation["Correlation Engine"]
  Correlation --> Report["DiagnosticReport"]
  Report --> GRPC
  GRPC --> SwiftUI
```

### Swift Components

#### `ProbeEngineManager`

Responsibilities:

- Finds the Go engine binary.
  - Prefer bundled app resource.
  - Fall back to repo `build/probe-engine` for developer runs.
- Starts the engine in server mode, not `--run-scan` mode.
- Creates and passes a unique Unix socket path via `TUNNELSCOPE_SOCKET`.
- Waits for `Health` readiness.
- Tracks process state.
- Stops the process on app exit.
- Provides a fallback kill path if cancellation or shutdown hangs.

#### `DiagnosticClient`

Responsibilities:

- Owns Swift gRPC connection over Unix socket.
- Calls `Health` for readiness.
- Calls `StartScan` and consumes streamed events.
- Exposes events as an async sequence or equivalent abstraction for the view model.
- Propagates cancellation to the gRPC stream.

#### `ScanViewModel`

Responsibilities:

- Starts scans through `DiagnosticClient`.
- Updates real progress from scan events.
- Tracks current probe, per-probe status, final report, raw JSON, and errors.
- Cancels active scan by cancelling the stream/context and, if necessary, asking `ProbeEngineManager` to stop the engine.

#### `ReportView`

Responsibilities:

- Shows summary and risk badge.
- Shows findings with confidence and evidence basis.
- Shows compact observed signals grouped by probe/source.
- Shows explicit not-tested items, including WebKit/WKWebView for v1.
- Supports raw JSON copy/export.

### Go Components

#### `api`

Responsibilities:

- Implements gRPC service methods.
- Converts protobuf configs/events/reports to internal types and back.
- Delegates scan behavior to `ScanRunner`.
- Does not own probe-specific business logic.

#### `scan` / `ScanRunner`

Responsibilities:

- Owns scan lifecycle.
- Applies scan config.
- Starts local HTTP server only when browser/WebRTC tests need it.
- Registers selected probes.
- Coordinates shared resources such as Playwright sessions.
- Collects evidence, warnings, and probe errors.
- Runs correlation and report generation.
- Emits scan lifecycle events.

#### `scheduler`

Responsibilities:

- Runs selected probes with context and per-probe timeout.
- Emits started/completed/failed/skipped/degraded events.
- Uses selected probe count for progress calculations.
- Honors cancellation promptly.
- Treats individual probe failures as degraded scan results where possible rather than failing the entire scan.

#### `probes/*`

Responsibilities:

- Collect evidence only.
- Emit normalized evidence plus raw provider-specific data.
- Do not decide overall risk.
- Do not create final user-facing findings.

#### `correlation`

Responsibilities:

- Consumes normalized evidence.
- Compares explicit signals.
- Produces confidence-aware findings.
- Applies multi-signal risk boosts.

#### `report`

Responsibilities:

- Builds the final `DiagnosticReport`.
- Produces both user-facing summary data and raw evidence export payload.
- Includes limitations, skipped probes, and provider/source metadata.

---

## 4. Evidence and Result Model

The current `Evidence.Data map[string]interface{}` can remain for raw provider/probe fields, but v1 needs structured metadata so correlation is not guessing from arbitrary maps.

### Evidence Fields to Add

- `source`: where the evidence came from.
  - Examples: `system`, `chrome`, `ip_api`, `bash_ws`, `local_heuristic`.
- `observation_level`: how strong/direct the observation is.
  - `confirmed_external_observation`
  - `observed_browser_signal`
  - `observed_network_signal`
  - `suspected_local_heuristic`
  - `not_tested`
- `subject`: what is being observed.
  - Examples: `dns_resolver`, `external_ip`, `route`, `browser_fingerprint`, `webrtc_ice`, `quic_connectivity`, `quic_path`.
- `summary`: short human-readable description for compact UI display.
- `data`: raw provider/probe fields.
- `metadata`: provider, version, elapsed time, endpoint, or caveat metadata.

### Probe Result

Introduce an internal `ProbeResult` shape used by the scheduler/runner:

- `probe_type`
- `status`: `completed`, `failed`, `skipped`, or `degraded`
- `evidence`: zero or more evidence items
- `warnings`: non-fatal limitations
- `error`: fatal probe error if any
- `provider`: provider used, where applicable
- `started_at`, `completed_at`, `duration_ms`

The public report should include enough of this to explain skipped/degraded probes.

---

## 5. DNS Leak Provider Design

### Interface

Define a provider abstraction:

```go
type DNSLeakProvider interface {
    Name() string
    Observe(ctx context.Context) (*DNSLeakObservation, error)
}
```

`DNSLeakObservation` should include:

- nonce or test ID,
- observed resolver IPs,
- resolver geo/ASN/org if available,
- provider raw response,
- observation level,
- confidence basis,
- provider caveats.

### Default Provider: `ip-api`

Use `ip-api` EDNS as the default simple external observation provider.

Flow:

1. Generate a 32-character random nonce.
2. Request `http://<nonce>.edns.ip-api.com/json`.
3. Parse DNS resolver IP/geo/ASN fields from JSON.
4. Emit evidence:
   - `source = ip_api`
   - `subject = dns_resolver`
   - `observation_level = confirmed_external_observation`

Caveats:

- Must be configurable/disableable.
- Free endpoint restrictions must be documented.
- Use HTTP unless paid/pro supports HTTPS; do not pretend this is private from the network path.

### Secondary/Dev Provider: `bash.ws`

Optionally implement as experimental/dev provider.

Flow:

1. Fetch ID from `https://bash.ws/id`.
2. Trigger lookups such as `1.<id>.bash.ws`.
3. Fetch `https://bash.ws/dnsleak/test/<id>?json`.
4. Emit evidence as external observation.

Caveats:

- Treat as best-effort because API/SLA/terms are less formal.
- Do not hard-depend on it for product correctness.

### Local Fallback Provider

Local fallback collects:

- `scutil --dns` resolvers,
- direct resolver query results,
- route/interface context,
- IPv4/IPv6 DNS reachability as best-effort local observations.

Emit:

- `source = local_heuristic`
- `subject = dns_resolver`
- `observation_level = suspected_local_heuristic`

Local fallback can support suspicion but must not claim confirmed DNS leakage.

---

## 6. Browser and WebRTC Design

### Browser Source Labels

Add browser evidence source labels from day one:

- `chrome` for v1 required browser evidence.
- `webkit` scaffolded but not required in v1.
- Future-compatible labels: `safari`, `firefox`.

### Chrome/Playwright Browser Evidence

Use installed Chrome with an isolated temporary profile. The probe should collect:

- user agent,
- browser language and languages,
- timezone,
- platform,
- screen metrics,
- WebGL vendor/renderer when the page can access WebGL; if unavailable, emit a limitation,
- selected client hints where available,
- browser test page URL and collection timestamp.

Do not overclaim DoH behavior unless it can be observed reliably. If Chrome DNS-over-HTTPS settings cannot be inspected safely, report it as not observed.

### Chrome WebRTC Evidence

Use a local test page served by the Go engine and driven through Playwright. Collect:

- ICE candidates,
- candidate type: host, srflx, relay,
- candidate IPs,
- private/local/public classification,
- STUN server used,
- browser source `chrome`,
- comparison hints against external IP evidence.

Correlation should flag a high-confidence WebRTC leak only when evidence supports it, for example a public srflx IP differs from the observed external IP or matches non-VPN/ISP metadata.

### WKWebView Scaffold

Keep schema/API/report support for `webkit`, but v1 does not require a WKWebView probe to pass. The UI should state:

- Chrome tested.
- WebKit/WKWebView not tested in v1 / planned.

This keeps the design aligned with future Safari/WebKit comparison without adding v1 coordination complexity.

---

## 7. QUIC/HTTP3 Design

Separate two concepts:

1. **QUIC connectivity:** whether a QUIC/HTTP3 connection to a known endpoint succeeds.
2. **QUIC path inference:** whether UDP/QUIC path/interface differs from TCP/HTTP2 path/interface.

For v1:

- Always label connectivity evidence as connectivity only.
- Only emit path-leak findings if the implementation can actually compare route/interface for UDP and TCP.
- If path comparison is unavailable, emit `quic_path` evidence with `observation_level = not_tested` or a degraded probe warning.
- Avoid security shortcuts such as `InsecureSkipVerify` unless the probe explicitly documents why certificate validation is irrelevant for the measurement. Prefer normal TLS verification for external endpoints.

---

## 8. Correlation and Risk Model

Findings should be created only from explicit comparisons, not from mere presence of evidence.

### Examples of Valid Findings

- **DNS resolver externally observed:** external provider observes resolver IPs inconsistent with the expected VPN/provider/network context.
- **WebRTC leak:** Chrome exposes public srflx candidates that differ from the external IP or align with non-VPN/ISP metadata.
- **Browser fingerprint mismatch:** Chrome timezone/language/client hints are inconsistent with external IP geolocation.
- **Route issue:** default route or selected destination route does not appear to use a VPN interface when VPN is expected or likely.
- **QUIC path issue:** UDP/QUIC and TCP/HTTP route/interface differ and this difference is relevant to the VPN expectation.

### Invalid Findings to Remove

- Do not create `ip_mismatch` just because an external IP was retrieved.
- Do not create a DNS leak warning solely because macOS has multiple resolvers.
- Do not claim browser/WebRTC testing succeeded if only a placeholder evidence item was emitted.

### Confidence and Risk

Confidence should account for observation level:

- `confirmed_external_observation`: high baseline confidence.
- `observed_browser_signal`: medium to high depending on signal.
- `observed_network_signal`: medium to high depending on directness.
- `suspected_local_heuristic`: low to medium.
- `not_tested`: no risk contribution.

Multiple independent leak signals can boost overall risk. Single heuristic signals should not produce critical risk.

Reports should expose the confidence basis in plain English.

---

## 9. gRPC/API Design

Update protobuf so scan events carry structured lifecycle state and final reports directly.

### Event Types

- `SCAN_STARTED`
- `PROBE_STARTED`
- `PROBE_COMPLETED`
- `PROBE_FAILED`
- `PROBE_SKIPPED`
- `PROBE_DEGRADED`
- `SCAN_COMPLETED`
- `SCAN_CANCELLED`

### Event Payload

Avoid embedding the final report JSON in a fake evidence object. Use either:

- `oneof payload { Evidence evidence; DiagnosticReport report; ProbeResult probe_result; }`, or
- explicit optional event fields for evidence, report, and probe result.

### Scan Config Fields

Include:

- enabled probes,
- DNS provider choice,
- external providers enabled/disabled,
- local fallback enabled/disabled,
- browser tests enabled,
- WebKit tests enabled but default false and not required,
- Chrome path override,
- per-probe timeout,
- total scan timeout.

### Compatibility

The CLI `--run-scan` path can remain for developer/debug use, but it should call the same `ScanRunner` as gRPC. It must not become a separate architecture.

---

## 10. UI Design

### Scan Screen

Show:

- real progress from events,
- current probe name/status,
- per-probe status list after a scan starts,
- cancellation button wired to actual cancellation,
- provider/degraded warnings if they occur during scan.

### Report Screen

Show:

- risk summary,
- findings with severity, confidence, and evidence basis,
- compact “Signals observed” grouped by source/probe,
- skipped/degraded/not-tested probes,
- raw JSON copy/export.

### Settings / Advanced Config

For v1, keep minimal:

- external provider enable/disable,
- DNS provider selection if multiple providers are compiled in,
- Chrome path override,
- browser tests enable/disable.

---

## 11. Error Handling and Degraded Mode

Scans should degrade rather than fail wholesale when possible.

Expected behavior:

- Chrome missing: skip Chrome/browser/WebRTC probes with clear message; continue network probes.
- Playwright launch fails: mark browser/WebRTC degraded or failed; continue network probes.
- DNS external provider unavailable: fall back to local heuristic if enabled; lower confidence.
- External providers disabled: use local heuristic only; say confirmed external DNS observation was not performed.
- Local HTTP server failure: browser/WebRTC probes fail or skip; network probes continue.
- Individual probe timeout: emit probe failed/degraded event and include limitation in report.
- User cancellation: cancel gRPC stream/context, stop probes, clean up browser/temp dirs, emit cancellation state.
- Go engine crash: Swift shows engine failure and offers retry.

No report should hide skipped/degraded probes.

---

## 12. Testing Strategy

### Go Unit Tests

- DNS provider response parsers using recorded JSON fixtures.
- DNS provider selection and fallback.
- Local fallback resolver parsing.
- Browser/WebRTC JavaScript parsing helpers.
- IP classification helpers.
- Correlation rules with synthetic normalized evidence.
- Risk scoring and confidence-basis text.
- Scheduler progress, selected-probe count, cancellation, skip/degraded handling.
- Report generation including skipped/degraded/not-tested entries.

### Go Integration Tests

- Local fake DNS provider HTTP server.
- Local static browser test page.
- Playwright browser collection, skipped when Chrome unavailable.
- WebRTC collection, skipped or degraded when environment blocks STUN.
- gRPC `Health` and `StartScan` streaming contract.
- CLI `--run-scan` uses same runner path.

### Swift Tests

- Proto/report decoding.
- View model state transitions from fake scan-event stream.
- Engine manager binary path and socket path resolution.
- Cancellation state transition.

### Manual/System Tests

- No VPN baseline.
- VPN active baseline.
- Chrome missing.
- External providers disabled.
- DNS provider failure.
- Cancellation mid-scan.
- Packaged app run.
- Developer `make build`, `swift build`, and `swift run` flows.

---

## 13. Packaging and Distribution Scaffold

Use staged packaging.

### Stage 1: Developer Flow Always Works

Commands:

- `make build`
- `cd TunnelScopeApp && swift build`
- `cd TunnelScopeApp && swift run TunnelScope`

The app should find the development `build/probe-engine` when not running from a bundle.

### Stage 2: Packaged App Scaffold

Add reproducible app packaging that:

- embeds `probe-engine`,
- embeds static browser test assets,
- makes the app find bundled engine before dev binary,
- documents required entitlements,
- documents codesign and notarization steps,
- documents Chrome/automation permission caveats.

### Stage 3: README Alignment

README should document both:

- developer flow,
- packaged-app flow.

It should also list which probes are real in v1, which are degraded/fallback, and which are future work.

---

## 14. Acceptance Criteria

Architecture-aligned v1 is complete when:

1. SwiftUI starts the Go engine in server mode and communicates over gRPC Unix socket.
2. `Health` readiness works from Swift.
3. `StartScan` streams real probe events and a typed final report.
4. Cancel stops the active scan and cleans up browser/temp resources.
5. DNS probe supports the `DNSLeakProvider` interface, `ip-api` as the default provider, and local fallback. `bash.ws` remains an optional/dev provider and is not required for v1 completion.
6. DNS provider caveats and external data sharing are documented.
7. Chrome browser evidence is collected with Playwright from an isolated profile.
8. Chrome WebRTC ICE evidence is collected and classified.
9. WKWebView/WebKit is represented as not tested/scaffolded, not required.
10. QUIC evidence does not overclaim path leak detection without path comparison.
11. Correlation no longer produces findings merely because an IP exists or multiple resolvers exist.
12. Report includes summary, findings, compact observed signals, skipped/degraded probes, confidence basis, and raw evidence JSON.
13. Swift UI renders summary, findings, observed signals, not-tested/degraded sections, and raw JSON export/copy.
14. Go tests cover providers, correlation, scheduler lifecycle, report generation, and gRPC streaming.
15. Swift tests cover decoding and view-model event transitions.
16. Developer build/run flow works.
17. Packaged app scaffold and entitlements/signing documentation exist.
18. README claims match actual implementation.

---

## 15. Implementation Planning Notes

The implementation plan should preserve working software after each milestone. Recommended milestone order:

1. Shared scan runner and typed event/report model.
2. Go gRPC streaming contract cleanup.
3. Swift subprocess lifecycle and gRPC client integration.
4. Scheduler cancellation/progress/skip/degraded semantics.
5. DNS provider abstraction and `ip-api` implementation.
6. Chrome Playwright browser evidence.
7. Chrome WebRTC evidence.
8. Correlation/risk/report rewrite around normalized evidence.
9. UI report/signals/raw export updates.
10. Packaging scaffold and README correction.

Each milestone should include tests and should avoid widening scope beyond the v1 contract.
