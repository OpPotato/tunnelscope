# VPN Leak Detector — Architecture Design

**Date:** 2026-05-25
**Status:** Approved
**Approach:** A — Unified Go Backend with SwiftUI Frontend

---

## 1. High-Level Architecture

### Components

```
┌─────────────────────────────────────────────────────────────┐
│                    SwiftUI macOS App                         │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐ │
│  │   Main UI   │  │  WKWebView  │  │  Report Visualizer  │ │
│  │  (SwiftUI)  │  │  (WebKit)   │  │    (SwiftUI)        │ │
│  └─────────────┘  └──────┬──────┘  └─────────────────────┘ │
│                          │                                   │
│  ┌─────────────────────────────────────────────────────────┐│
│  │           gRPC Client (Unix Socket)                     ││
│  └─────────────────────────────────────────────────────────┘│
└──────────────────────────┬──────────────────────────────────┘
                           │
┌──────────────────────────┴──────────────────────────────────┐
│              Go Diagnostic Engine (subprocess)               │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐ │
│  │   gRPC      │  │   Probe     │  │   Report Engine     │ │
│  │   Server    │  │   Scheduler │  │   (correlation)     │ │
│  └─────────────┘  └──────┬──────┘  └─────────────────────┘ │
│                          │                                   │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐ │
│  │  Network    │  │   Browser   │  │   Local HTTP        │ │
│  │  Probes     │  │  Automation │  │   Server (WKWebView)│ │
│  │  (Go)       │  │  (Playwright│  │                     │ │
│  └─────────────┘  └─────────────┘  └─────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

### Component Responsibilities

| Component | Language | Responsibility |
|-----------|----------|----------------|
| **SwiftUI App** | Swift | Native UI, permission management, WKWebView hosting, report visualization, timeline/correlation views |
| **gRPC Server** | Go | API surface for SwiftUI, request routing, lifecycle management |
| **Probe Scheduler** | Go | Concurrent probe orchestration, timeout handling, cancellation |
| **Network Probes** | Go | DNS leak detection, IPv6 leak detection, external IP correlation, ASN/provider lookup, route/interface inspection, QUIC/HTTP3 path analysis |
| **Browser Automation** | Go | Playwright integration to automate installed Chrome, WebRTC/STUN leak tests, TLS fingerprint collection |
| **Local HTTP Server** | Go | Serves diagnostic pages to WKWebView for WebKit-based tests |
| **Report Engine** | Go | Evidence correlation, confidence scoring, discrepancy explanation generation, structured report output |

### Data Flow

1. **User initiates scan** → SwiftUI calls `StartScan(config)` via gRPC
2. **Go engine receives request** → Probe Scheduler spawns goroutines for each test category
3. **Probes run concurrently** → Each probe produces `Evidence` structs with raw findings
4. **Browser tests run** → Playwright launches Chrome, runs JavaScript leak tests, collects results
5. **WKWebView tests run** → Swift loads local HTTP server page, JavaScript collects WebKit-visible signals, reports back to Go via HTTP POST
6. **Evidence collected** → All probes write to a thread-safe evidence store
7. **Correlation** → Report Engine analyzes evidence, detects mismatches, computes confidence scores
8. **Report returned** → gRPC streams progress events, then returns final `DiagnosticReport`
9. **SwiftUI visualizes** → Renders findings, explanations, confidence scores, timeline

### Key Design Decisions

- **Go as single subprocess:** Launched by Swift on app start, kept alive for session duration. Swift monitors process health and restarts if needed.
- **gRPC with streaming:** `StartScan` returns a server-stream for real-time progress updates. Final report is a unary response.
- **Evidence-first:** Every probe produces raw evidence before any interpretation. Correlation logic is separate from collection.
- **Confidence scoring:** Each finding gets a confidence score (0.0–1.0) based on signal strength, sample size, and cross-validation.

---

## 2. Hardest Engineering Problems & Detection Vectors

### 2.1 QUIC/HTTP3 Path Analysis

**Why it's hard:** QUIC runs over UDP with connection migration, encrypted headers, and 0-RTT. You can't just `tcpdump` it. HTTP/3 is QUIC + QPACK. The path (which interface, which route) matters more than the payload.

**Approach:**
- **Probe strategy:** Issue HTTP/3 requests to test endpoints (e.g., `cloudflare-quic.com`, Google servers) using Go's `quic-go` or `net/http` with HTTP/3 support.
- **Path correlation:** Use `getsockopt` with `SO_PKTINFO` or `IP_RECVIF` to determine which interface the UDP socket bound to. On macOS, `getifaddrs` + routing table inspection tells us which interface a given destination would use.
- **Discrepancy detection:** If HTTP/3 requests exit via a different interface than TCP/HTTP2 requests to the same ASN, flag as potential split-tunneling or route leak.
- **Limitation:** We cannot decrypt QUIC payloads, but we don't need to. We care about *which path* the traffic takes, not what's inside.

**Confidence scoring:** Medium (0.6). Routing tables can be complex; a different interface for UDP vs TCP isn't always a leak.

### 2.2 WebRTC/STUN Leak Testing

**Why it's hard:** WebRTC can establish peer connections that bypass the VPN tunnel by finding the "best" path (often the direct route). STUN servers reveal public IPs. TURN relays can mask this, but many VPNs don't force TURN.

**Approach:**
- **Playwright + installed Chrome:** Navigate to a self-hosted test page (served by Go's local HTTP server) that uses `RTCPeerConnection` to gather ICE candidates.
- **ICE candidate analysis:** Collect `srflx` (server-reflexive = public IP via STUN) and `host` (local IP) candidates. Compare against VPN-assigned IP.
- **Cross-browser:** WKWebView also runs a WebRTC test via JavaScript, but WebKit's WebRTC stack differs from Chrome's. We run both and flag discrepancies.
- **STUN server selection:** Use public STUN servers (Google, Cloudflare) and also attempt to use the VPN provider's DNS to resolve a STUN hostname to detect DNS-based routing issues.

**Confidence scoring:** High (0.85) if `srflx` candidate IP ≠ VPN IP and matches ISP IP. Medium (0.5) if only `host` candidates leak local IPs.

### 2.3 macOS NetworkExtension Limitations

**Why it's hard:** NetworkExtension is the modern API for VPNs, packet filtering, and DNS proxying on macOS. But it requires special entitlements from Apple, and you can't arbitrarily inspect other apps' traffic without a System Extension (which requires user approval and is harder to distribute).

**Approach:**
- **We do NOT need NetworkExtension entitlements for this app.** We are a diagnostic tool, not a VPN or packet filter.
- **Interface inspection:** Use `SCNetworkInterfaceCopyAll` and `getifaddrs` to enumerate interfaces. Identify utun/tun/pptp interfaces as likely VPN tunnels.
- **Route table inspection:** Parse `netstat -rn` or use `sysctl` to inspect routing tables. Detect if default route points to VPN interface.
- **DNS resolver inspection:** Read `/etc/resolv.conf` (though macOS often ignores it) and use `SCDynamicStoreCopyProxies` / `dns-sd` to discover actual resolver configuration.
- **Limitation:** We cannot see packets from other apps. We can only infer behavior from system state + our own probes.

**Key insight:** We don't need to sniff traffic. We infer leaks by comparing what *our* probes see vs what the system configuration claims.

### 2.4 Browser Fingerprint Collection

**Why it's hard:** Fingerprinting is a cat-and-mouse game. We need to collect enough signals to detect mismatches without becoming a fingerprinting library ourselves.

**Approach:**
- **Collected signals (via JavaScript in Chrome + WKWebView):**
  - User-Agent string
  - Accept-Language header
  - Timezone (`Intl.DateTimeFormat().resolvedOptions().timeZone`)
  - Screen resolution, color depth, pixel ratio
  - Canvas/WebGL fingerprints (hash of rendered image)
  - Fonts list
  - WebRTC capabilities
  - TLS JA3 fingerprint (from Go side, by making TLS handshake and computing JA3 hash)
- **Mismatches we detect:**
  - Timezone ≠ VPN endpoint timezone
  - Language ≠ VPN endpoint country language
  - Canvas fingerprint differs between Chrome and WKWebView (expected, but useful for correlation)
  - JA3 fingerprint flagged as "datacenter" or "VPN" in known database

**Privacy consideration:** We compute fingerprints locally. No fingerprint data leaves the device except in the user's own diagnostic report (which they control).

### 2.5 DNS Resolver Behavior on macOS

**Why it's hard:** macOS DNS resolution is complex. `mDNSResponder` handles caching, discovery, and VPN DNS. `/etc/resolv.conf` is often a lie. VPN apps may push DNS servers via NetworkExtension.

**Approach:**
- **Direct DNS probes:** Use Go's `net.Resolver` with custom Dialer to send DNS queries to specific servers (system default, Google 8.8.8.8, Cloudflare 1.1.1.1) and compare responses.
- **DNS leak test:** Query a unique hostname (e.g., `<uuid>.dnsleak.example.com`) to a controlled DNS server. If the authoritative server sees queries from non-VPN DNS resolvers, it's a leak.
- **macOS resolver discovery:** Use `scutil --dns` to discover actual resolver configuration, including VPN-pushed resolvers.
- **IPv6 DNS:** Explicitly test AAAA record resolution and whether IPv6 DNS servers are reachable outside the VPN tunnel.

**Confidence scoring:** High (0.9) if DNS queries exit via ISP resolver while VPN claims to tunnel all traffic.

### 2.6 Correlation Logic & Confidence Scoring

**Why it's hard:** A single discrepancy might be noise. Multiple correlated discrepancies are strong evidence. We need a principled way to combine signals.

**Approach:**
- **Evidence model:** Each probe produces `Evidence` with:
  - `category` (DNS, IP, WebRTC, Route, Browser, etc.)
  - `finding` (raw data)
  - `severity` (info, warning, critical)
  - `confidence` (0.0–1.0, per-probe)
- **Correlation rules (examples):**
  - If DNS leak (conf 0.9) AND WebRTC leak (conf 0.85) → Combined confidence 0.95, finding: "Multiple layers leaking ISP identity"
  - If VPN IP is datacenter ASN (conf 0.8) AND JA3 fingerprint is generic (conf 0.6) → Combined confidence 0.7, finding: "VPN endpoint may be flagged as proxy, not a true leak"
  - If timezone mismatch (conf 0.7) AND language mismatch (conf 0.5) → Combined confidence 0.75, finding: "Browser locale inconsistent with VPN endpoint"
- **Scoring method:** Use Dempster-Shafer theory or simple Bayesian combination. For v1, we use a weighted average with boost for multi-category correlation and penalty for single-point failures.
- **Explanation generation:** Template-based natural language explanations. E.g., "Your DNS queries are reaching Cloudflare via your ISP's resolver (192.0.2.1) instead of the VPN tunnel. This suggests split-tunnel DNS configuration."

### Detection Vectors Used by Major Services

| Service | Likely Detection Method | What We Test |
|---------|------------------------|--------------|
| **YouTube/Google** | IP geolocation + ASN classification (datacenter flag), Google account region history, payment method country | IP correlation, ASN mismatch, timezone mismatch |
| **Netflix** | IP geolocation, DNS resolver location, TLS fingerprint (known VPN TLS configs), WebRTC local IP | DNS leak, IP correlation, TLS fingerprint |
| **General sites** | IP geolocation, browser language/timezone, HTML5 geolocation API permission, cookie region history | Timezone, locale, IP correlation |

### Threat Model

**What we protect against (detect):**
- User believes VPN is hiding location, but system/network/browser leaks reveal true location
- VPN endpoint is itself flagged/blocked, giving user a false sense of security

**What we do NOT protect against:**
- Active fingerprinting by sophisticated adversaries (we're diagnostic, not anti-detect)
- VPN logging or misconfiguration at the provider
- Browser extensions that modify traffic independently

**Privacy considerations:**
- All probes use test endpoints (no user browsing history accessed)
- No data sent to our servers (app is fully local)
- User can inspect all probe code (open source)
- Diagnostic reports are local files; user chooses to share

---

## 3. macOS Entitlements, Permissions, and Libraries

### Required Entitlements

| Entitlement | Purpose | Required? |
|-------------|---------|-----------|
| `com.apple.security.network.client` | Outbound HTTP/HTTPS/DNS probes | **Yes** |
| `com.apple.security.network.server` | Local HTTP server for WKWebView tests | **Yes** |
| `com.apple.security.cs.allow-jit` | Playwright/Chromium requires JIT for V8 | **Yes** (if Playwright launches Chrome) |
| `com.apple.security.automation.apple-events` | Automating Chrome via Apple Events (Playwright) | **Yes** |
| `com.apple.security.temporary-exception.apple-events` | Specific allowance for `com.google.Chrome` | Likely needed |
| `com.apple.security.inherit` | Child process inherits sandbox | For Go subprocess |

**Not needed (and we should avoid):**
- `com.apple.security.network.extension` — We are not a VPN or packet filter
- `com.apple.developer.system-extension.install` — We are not installing system extensions
- `com.apple.security.device.camera/microphone` — WebRTC tests don't need real media; we use `getUserMedia` constraints or mock streams

### Permission Prompts

- **Automation permission:** macOS will prompt the user to allow the app to control Chrome. This is unavoidable with Playwright. We should detect denial and gracefully degrade (skip Chrome tests, show explanation).
- **Network permission:** Standard for any network app; usually silent unless firewall is active.

### Go Libraries

| Purpose | Library | Notes |
|---------|---------|-------|
| gRPC server | `google.golang.org/grpc` | Standard, well-maintained |
| HTTP/3 + QUIC | `github.com/quic-go/quic-go` | Best Go QUIC implementation |
| DNS | `github.com/miekg/dns` | Full DNS control, custom resolvers |
| Playwright | `github.com/playwright-community/playwright-go` | Go bindings for Playwright; less mature than Python/Node but functional |
| TLS fingerprint (JA3) | `github.com/salesforce/ja3` or custom | Compute JA3 from handshake |
| IP geolocation | `ip-api.com`, `ipinfo.io` | Free tiers; we should support multiple providers for redundancy |
| ASN lookup | `ipinfo.io`, `bgp.he.net` | Or use local ASN database (e.g., MaxMind GeoLite2 ASN) |
| Routing table | `golang.org/x/net/route` + `syscall` | macOS-specific routing table parsing |
| Network interfaces | Standard `net` package + `syscall` | `getifaddrs` via cgo or pure Go |

### Swift Libraries

| Purpose | Framework | Notes |
|-----------|-----------|-------|
| UI | SwiftUI | Native, modern, macOS 11+ |
| Web content | WebKit / WKWebView | Embedded browser tests |
| Network config | SystemConfiguration | `SCDynamicStore`, `SCNetworkInterface` |
| Process management | Foundation | `Process` API to launch Go binary |
| gRPC client | `grpc-swift` | Official Swift gRPC implementation |

### Playwright + Installed Chrome Considerations

- **Chrome detection:** Check `/Applications/Google Chrome.app`, `~/Applications/Google Chrome.app`, or `mdfind kMDItemCFBundleIdentifier = "com.google.Chrome"`.
- **User data dir:** Playwright should use a temporary user data directory to avoid interfering with the user's real Chrome profile.
- **Headed vs headless:** Headless Chrome is easily detected by sites. For our self-hosted test page, headless is fine. If we ever test against real sites, we may need headed mode.
- **Chrome version compatibility:** Playwright Go downloads a specific browser version by default. Since we're using *installed* Chrome, we need to ensure the Playwright version is compatible with the user's Chrome version. This is a maintenance burden. We should either:
  - Pin Playwright to a version range and warn if Chrome is too old/new
  - Or use Playwright's `executablePath` to point to installed Chrome and accept compatibility risk

**Recommendation:** Use `executablePath` with installed Chrome, but catch launch errors and show a helpful message: "Chrome version may be incompatible with Playwright. Please update Chrome or the app."

---

## 4. Module Boundaries & API Design

### Go Backend Modules

```
probe-engine/
├── cmd/server/           # gRPC server entry point
├── internal/
│   ├── api/              # gRPC service definitions + handlers
│   ├── scheduler/        # Probe orchestration, concurrency, timeouts
│   ├── probes/           # Individual probe implementations
│   │   ├── dns/          # DNS leak detection
│   │   ├── ip/           # External IP, ASN, geolocation
│   │   ├── route/        # Routing table, interface inspection
│   │   ├── quic/         # HTTP/3 path analysis
│   │   ├── webrtc/       # WebRTC/STUN leak (via Playwright)
│   │   └── browser/      # Browser fingerprint collection
│   ├── correlation/      # Evidence aggregation, confidence scoring
│   ├── report/           # Report generation, templating
│   ├── playwright/       # Playwright lifecycle management
│   └── httpserver/       # Local HTTP server for WKWebView tests
└── pkg/
    └── types/            # Shared types (Evidence, Report, Config)
```

**Module rules:**
- `probes/` packages depend only on `pkg/types/` and standard libraries
- `correlation/` depends on `pkg/types/` only (no probe internals)
- `scheduler/` orchestrates probes but doesn't know their implementation details
- `api/` is the only package that imports `scheduler`, `correlation`, and `report`

### gRPC API Surface

```protobuf
service DiagnosticService {
  // Start a diagnostic scan, stream progress events
  rpc StartScan(ScanConfig) returns (stream ScanEvent);
  
  // Get the final report (can also be included in last ScanEvent)
  rpc GetReport(ReportRequest) returns (DiagnosticReport);
  
  // Health check for process monitoring
  rpc Health(HealthRequest) returns (HealthResponse);
}

message ScanConfig {
  repeated ProbeType probes = 1;  // Which probes to run; empty = all
  bool include_browser_tests = 2;
  bool include_webrtc_tests = 3;
  string chrome_path = 4;  // Optional override
}

message ScanEvent {
  string probe_id = 1;
  ProbeType type = 2;
  ProbeStatus status = 3;  // STARTED, COMPLETED, FAILED
  Evidence evidence = 4;   // Populated on COMPLETED
  string error = 5;        // Populated on FAILED
  float progress = 6;      // 0.0 - 1.0 overall progress
}

message DiagnosticReport {
  string report_id = 1;
  int64 timestamp = 2;
  repeated Finding findings = 3;
  repeated Evidence all_evidence = 4;
  Summary summary = 5;
}

message Finding {
  string id = 1;
  FindingCategory category = 2;
  Severity severity = 3;
  float confidence = 4;
  string title = 5;
  string explanation = 6;
  repeated string related_evidence_ids = 7;
  repeated string correlated_finding_ids = 8;
}
```

### SwiftUI ↔ Go Coordination

- **Process lifecycle:** Swift launches `probe-engine` on app start. If it crashes, Swift restarts it (with backoff).
- **WKWebView coordination:** Go's `httpserver` listens on `127.0.0.1:0` (random local port). Swift loads `http://127.0.0.1:<port>/test.html` in WKWebView. JavaScript on the page collects signals and POSTs them back to the Go server.
- **Playwright coordination:** Go manages Playwright entirely. Swift only knows that "browser tests" are running via progress events.

---

## 5. Data Models & Report Structure

### Evidence Model (raw probe output)

```go
type Evidence struct {
    ID        string
    ProbeType ProbeType
    Timestamp time.Time
    Data      map[string]interface{} // Probe-specific raw data
    Metadata  map[string]string      // Probe config, source IP, etc.
}
```

Examples:
- **DNS probe:** `{"queries": [{"server": "8.8.8.8", "response_ip": "93.184.216.34"}], "system_resolver": "192.168.1.1"}`
- **IP probe:** `{"external_ip": "203.0.113.45", "asn": "AS15169", "org": "Google LLC", "country": "US"}`
- **WebRTC probe:** `{"ice_candidates": [{"type": "srflx", "ip": "203.0.113.45"}], "browser": "chrome"}`

### Finding Model (interpreted result)

```go
type Finding struct {
    ID              string
    Category        FindingCategory // DNS_LEAK, IP_MISMATCH, WEBRTC_LEAK, etc.
    Severity        Severity        // INFO, WARNING, CRITICAL
    Confidence      float64         // 0.0 - 1.0
    Title           string          // "DNS queries leaking to ISP resolver"
    Explanation     string          // Natural language explanation
    EvidenceIDs     []string        // Links to raw evidence
    CorrelatedIDs   []string        // Links to other findings
}
```

### Report Structure

```go
type DiagnosticReport struct {
    ID        string
    Timestamp time.Time
    Config    ScanConfig
    
    Summary struct {
        OverallRisk   RiskLevel // LOW, MEDIUM, HIGH, CRITICAL
        LeakCount     int
        MismatchCount int
        VPNLikely     bool // Is a VPN interface detected?
    }
    
    Findings []Finding
    Evidence []Evidence // All raw evidence included for transparency
    
    // Grouped views
    ByCategory map[FindingCategory][]Finding
    BySeverity map[Severity][]Finding
}
```

---

## 6. Testing Strategy & Safe/Legal Test Methods

### How to Test Without Violating ToS

**Principle:** We never attempt to bypass geo-restrictions or access content. We only collect network metadata.

**Safe test endpoints:**
- **DNS:** Use `dns.google`, `cloudflare-dns.com`, or our own controlled subdomain (e.g., `probe.tunnelscope.dev` with unique UUID per scan)
- **IP/ASN:** `https://ipinfo.io/json`, `https://ip-api.com/json/` — these exist for exactly this purpose
- **WebRTC:** Self-hosted test page (no external service needed). We use our own STUN/TURN servers or public STUN servers (Google, Cloudflare) which are explicitly designed for this.
- **HTTP/3:** `https://cloudflare-quic.com`, `https://www.google.com` (supports HTTP/3). We make a single request, not scrape content.
- **TLS fingerprint:** We make a TLS handshake to a test server and compute JA3. No application data exchanged.

**What we do NOT do:**
- Attempt to access Netflix, YouTube, or other streaming services
- Scrape content or bypass CAPTCHAs
- Use residential proxies or exit nodes
- Test against paid APIs without user consent

### Self-Testing Scenarios

To validate the app, we need controlled leak scenarios:

1. **No VPN:** Baseline — should detect ISP IP, no VPN interface
2. **VPN with no leaks:** All traffic routes through VPN, DNS uses VPN resolver
3. **VPN with DNS leak:** Configure system to use ISP DNS while VPN is active
4. **VPN with IPv6 leak:** Enable IPv6 on interface but VPN only tunnels IPv4
5. **VPN with WebRTC leak:** Use a VPN that doesn't block WebRTC
6. **Split tunneling:** Configure VPN to exclude certain apps/domains
7. **VPN endpoint flagged:** Use a well-known datacenter IP (e.g., DigitalOcean) — app should flag as "likely VPN/proxy" not "leak"

**Testing infrastructure:** A small test harness that can simulate these scenarios in VMs or Docker containers. For macOS-specific behavior, we need real macOS machines or VMs.

---

## 7. Privacy & Security Considerations

### Data Handling

- **All probe data stays local.** No telemetry, no cloud processing.
- **Report files** are JSON files saved to user's chosen location. They contain IP addresses, ASN info, and browser fingerprints. User controls sharing.
- **No persistent storage** of probe data in the app. Each scan is independent.

### Minimizing Fingerprinting Surface

- We collect browser fingerprints only to detect mismatches, not to build a tracking database.
- We should document exactly what signals we collect and why.
- Consider open-sourcing the probe engine so users can audit what it does.

### Sandboxing

- App should be sandboxed with minimal entitlements.
- Go subprocess inherits sandbox.
- Playwright-launched Chrome runs in its own process (not sandboxed by our app, but Chrome's own sandbox applies).

---

## 8. Outstanding Questions / v2 Considerations

1. **Firefox/Safari testing:** Currently scoped to Chrome + WKWebView. Multi-browser support is v2.
2. **Real content testing:** We do not test against Netflix/YouTube/Amazon directly (ToS risk). A v2 might include a "content availability check" that only makes a HEAD request to see if HTTP 403 is returned, but this needs legal review.
3. **Mobile (iOS):** iOS NetworkExtension and app sandboxing are much more restrictive. Consider iOS as a separate product.
4. **Cloud correlation service:** Optional v2 feature where users can opt-in to contribute anonymized ASN/VPN detection data to improve our database.
5. **NetworkExtension integration:** Optional v2 feature where advanced users can install a system extension to see per-app traffic paths.

---

## 9. Architecture Decision Records

### ADR 001: Go + Swift over pure Swift

**Context:** Native macOS apps can be written entirely in Swift. However, network diagnostics benefit from Go's concurrency model, mature DNS/HTTP libraries, and cross-platform portability.

**Decision:** Use Go for the diagnostic engine, SwiftUI for the frontend, communicating via gRPC over Unix socket.

**Consequences:**
- (+) Better concurrency, richer network ecosystem in Go
- (+) Engine can be tested standalone without UI
- (-) Additional build complexity (Go + Swift toolchain)
- (-) Larger app bundle (includes Go binary)

### ADR 002: Playwright + installed Chrome over bundled Chromium

**Context:** Playwright typically downloads and bundles its own browser. Bundling Chromium would add ~150MB to the app bundle and require frequent updates.

**Decision:** Detect and use the user's installed Chrome. Fallback to WKWebView-only if Chrome is unavailable.

**Consequences:**
- (+) Smaller app bundle
- (+) Tests run against user's actual browser
- (-) Requires Chrome installation
- (-) Version compatibility risk between Playwright and Chrome
- (-) Requires automation entitlement for controlling another app

### ADR 003: Evidence-first correlation

**Context:** Many leak detection tools present findings directly without showing raw data. This reduces trust and makes debugging harder.

**Decision:** Separate collection (`Evidence`) from interpretation (`Finding`). Every report includes all raw evidence.

**Consequences:**
- (+) Transparency, debuggability
- (+) Correlation logic can be improved without changing probes
- (-) Larger report files
- (-) More complex data model
