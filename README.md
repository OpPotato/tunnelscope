# TunnelScope

A macOS VPN leak detector with a Go diagnostic engine and SwiftUI frontend.

---

## Overview

TunnelScope detects common VPN leaks and network misconfigurations that can expose your real identity even when you believe a VPN is active. It runs a comprehensive set of network, browser, and system probes, correlates the results, and produces a scored diagnostic report.

**What it detects:**

- **DNS leaks** — queries bypassing the VPN tunnel
- **IP leaks** — external IP mismatching the VPN endpoint
- **WebRTC leaks** — ICE candidates exposing local/public IPs
- **Route misconfigurations** — traffic taking non-VPN paths
- **QUIC/HTTP3 path leaks** — UDP traffic routing differently from TCP
- **Browser fingerprint mismatches** — locale, timezone, or fingerprint inconsistencies

All processing is local. No data leaves your machine.

---

## Architecture

```
┌─────────────────────────────┐
│         SwiftUI App         │
│   Native UI + WKWebView     │
└─────────────┬───────────────┘
              │ gRPC over Unix socket
┌─────────────┴───────────────┐
│   Go Probe Engine (subproc) │
│  ┌─────────┐  ┌──────────┐  │
│  │ gRPC    │  │ Scheduler│  │
│  │ Server  │──│ (probes) │  │
│  └─────────┘  └────┬─────┘  │
│                    │        │
│  ┌────┬────┬──────┼────┐   │
│  │DNS │IP  │Route │QUIC│   │
│  └────┴────┴──────┴────┘   │
│  ┌────────┐  ┌──────────┐  │
│  │Browser │  │WebRTC    │  │
│  │(Chrome)│  │(Chrome)  │  │
│  └────────┘  └──────────┘  │
│  ┌────────┐  ┌──────────┐  │
│  │Local   │  │Report    │  │
│  │HTTP    │  │Engine    │  │
│  │Server  │  │(correlate)│  │
│  └────────┘  └──────────┘  │
└─────────────────────────────┘
```

- **Frontend:** SwiftUI macOS app (macOS 11+)
- **Backend:** Go subprocess handling all diagnostics
- **Communication:** gRPC over Unix domain socket
- **Browser automation:** Playwright driving installed Chrome
- **WebKit tests:** WKWebView loading a local HTTP server page

---

## Components

### Network Probes

| Probe | What it checks |
|-------|----------------|
| **DNS** | System resolver discovery (`scutil --dns`), direct queries to multiple resolvers, IPv6 DNS reachability |
| **IP** | External IP, geolocation, ASN, and organization via ipinfo.io / ip-api.com |
| **Route** | Interface enumeration, VPN tunnel detection (utun/tun/tap), routing table parsing |
| **QUIC** | HTTP/3 connectivity to known endpoints, path/interface correlation |

### Browser & WebRTC Layer

| Probe | What it checks |
|-------|----------------|
| **Browser (Chrome)** | Playwright-launched Chrome runs JavaScript fingerprinting: user-agent, timezone, screen resolution, language |
| **WebRTC** | ICE candidate collection via `RTCPeerConnection`, STUN server reflexive IP detection |
| **WKWebView** | Embedded WebKit runs the same JavaScript tests for cross-browser comparison |

### Correlation & Reporting

- **Evidence-first:** each probe produces raw `Evidence` before any interpretation
- **Correlation rules:** multi-signal boosting, cross-category linking
- **Confidence scoring:** per-probe confidence (0.0–1.0), combined with weighted averaging
- **Risk summary:** overall risk level (low / medium / high / critical) based on leak and mismatch counts

---

## Building

### Prerequisites

- macOS 11+ (Build host and target)
- Go 1.23+
- Xcode with SwiftUI support
- Google Chrome installed (for Playwright-based tests)

### Build the Go binary

```bash
# CLI build (no Xcode needed)
make build

# Or run the script directly
./scripts/build.sh
```

This produces:
- `build/probe-engine` — the Go binary
- `build/static/` — copied web assets

### Build the macOS app

1. Open `TunnelScopeApp/TunnelScopeApp.xcodeproj` in Xcode
2. Embed `build/probe-engine` in the app bundle (Build Phases → Copy Files)
3. Build and sign with your Developer ID

### Entitlements

The app requires these sandbox entitlements:

- `com.apple.security.network.client` — outbound probes
- `com.apple.security.network.server` — local HTTP server for WKWebView
- `com.apple.security.cs.allow-jit` — Playwright / Chrome V8
- `com.apple.security.automation.apple-events` — controlling Chrome via Playwright

Full details in the [design doc](docs/superpowers/specs/2026-05-25-vpn-leak-detector-design.md).

---

## Testing

```bash
# Run all Go tests
make test

# Or directly
cd probe-engine && go test ./...

# Individual packages
go test ./pkg/types -v
go test ./internal/scheduler -v
go test ./internal/probes/dns -v
go test ./internal/correlation -v
```

Some tests (DNS queries, QUIC dial, Playwright initialization) require network access or Chrome installation. They will `Skip` gracefully if unavailable.

---

## Privacy & Security

- **All data stays local.** No telemetry, no cloud processing.
- **No persistent storage.** Each scan is independent; reports are transient.
- **Open source.** Every probe, correlation rule, and API handler is inspectable.
- **Control your reports.** Diagnostic reports are local JSON. You choose whether to share.
- **No content access.** We do not attempt to bypass geo-restrictions or access streaming service content. We only collect network metadata.

---

## License

MIT License. See `LICENSE` (if present) or the design doc for attribution.

---

## Contributing

- Architecture and design decisions: [docs/superpowers/specs/2026-05-25-vpn-leak-detector-design.md](docs/superpowers/specs/2026-05-25-vpn-leak-detector-design.md)
- Implementation plan and task tracking: [docs/superpowers/plans/2026-05-25-vpn-leak-detector-plan.md](docs/superpowers/plans/2026-05-25-vpn-leak-detector-plan.md)

---

## ADRs

| ADR | Decision |
|-----|----------|
| ADR 001 | Go backend + SwiftUI frontend over pure Swift |
| ADR 002 | Playwright + installed Chrome over bundled Chromium |
| ADR 003 | Evidence-first correlation (raw evidence separate from findings) |
