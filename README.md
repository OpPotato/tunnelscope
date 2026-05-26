# TunnelScope

A macOS VPN leak detector with a Go diagnostic engine and SwiftUI frontend.

---

## Overview

TunnelScope v1 focuses on Chrome-visible and network-visible VPN detection signals. It runs network, browser, and system probes, correlates the results, and produces a scored diagnostic report that highlights likely VPN leaks or misconfigurations.

TunnelScope cannot definitively explain YouTube, Google, or other provider account/content decisions. It reports the local and externally observed signals those services may be able to see; provider-side policy, account history, cookies, server-side experiments, and proprietary risk systems are outside TunnelScope's visibility.

**What v1 checks:**

- **DNS leaks** — resolver paths that may bypass the VPN tunnel
- **IP leaks** — public IP, ASN, organization, and geolocation visible to diagnostic providers when enabled
- **WebRTC leaks** — Chrome ICE candidates exposing local/public IPs
- **Route misconfigurations** — traffic taking non-VPN paths
- **QUIC/HTTP3 connectivity** — UDP/HTTP3 reachability; path/interface correlation is reported as not tested in v1
- **Browser fingerprint mismatches** — Chrome-visible locale, timezone, screen, language, and related metadata

TunnelScope is local-first. Some probes call configured external diagnostic providers, such as IP and DNS observation providers, when those probes are enabled. External providers can be disabled for lower-confidence local-only heuristics. Chrome WebRTC tests may contact Google STUN separately when WebRTC tests are enabled.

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

- **Frontend:** SwiftUI macOS app (macOS 15+)
- **Backend:** Go subprocess handling diagnostics
- **Communication:** gRPC over Unix domain socket
- **Browser automation:** Playwright driving installed Chrome
- **WebKit:** scaffolded for future comparison; Chrome is the tested browser target in v1

---

## Components

### Network Probes

| Probe | What it checks |
|-------|----------------|
| **DNS** | System resolver discovery (`scutil --dns`), local resolver heuristics, and optional external EDNS observation |
| **IP** | Public IP, geolocation, ASN, and organization via configured providers such as `ipinfo.io` / `ip-api.com` |
| **Route** | Interface enumeration, VPN tunnel detection (`utun`/`tun`/`tap`), routing table parsing |
| **QUIC** | HTTP/3 connectivity to known endpoints; path/interface correlation is scaffolded and reported as not tested in v1 |

### Browser & WebRTC Layer

| Probe | What it checks |
|-------|----------------|
| **Browser (Chrome)** | Playwright-launched Chrome runs JavaScript fingerprinting: user-agent, timezone, screen resolution, language |
| **WebRTC (Chrome)** | ICE candidate collection via `RTCPeerConnection`, using Google STUN (`stun:stun.l.google.com:19302`) when WebRTC tests are enabled |
| **WKWebView** | Scaffolded/future local WebKit path for cross-browser comparison; not the tested v1 target |

### Correlation & Reporting

- **Evidence-first:** each probe produces raw `Evidence` before interpretation
- **Correlation rules:** evidence-driven leak and mismatch findings, without placeholder findings for untested surfaces
- **Confidence scoring:** per-finding confidence derived from the supporting evidence; untested or local-only heuristics are labeled explicitly
- **Risk summary:** overall risk level (low / medium / high / critical) based on leak and mismatch counts

---

## Building and Running

### Prerequisites

- macOS 15+ (build host and target; matches `TunnelScopeApp/Package.swift`)
- Go 1.25+ (matches `probe-engine/go.mod`)
- Xcode command line tools with SwiftPM/SwiftUI support
- Google Chrome installed for v1 browser/WebRTC probes
- Playwright Go driver v1.57.0 installed for Chrome probes:

  ```bash
  cd probe-engine
  go run github.com/playwright-community/playwright-go/cmd/playwright@v0.5700.1 install
  ```

Chrome/browser probes are optional at runtime; network-only scans still work without Chrome/Playwright.

### Developer flow

Run from the repository root:

```bash
make build
```

Build the Swift app from the repository root:

```bash
cd TunnelScopeApp && swift build
```

Run the Swift app from the repository root:

```bash
cd TunnelScopeApp && swift run TunnelScope
```

`make build` builds the Go probe engine and copies static web assets:

- `build/probe-engine` — the Go binary
- `build/static/` — copied web assets

You can also run the build script directly:

```bash
./scripts/build.sh
```

### Packaging flow

```bash
./scripts/package-app.sh
```

This builds the Go probe engine, builds the Swift app in release mode, and creates:

- `build/TunnelScope.app/Contents/MacOS/TunnelScope`
- `build/TunnelScope.app/Contents/Resources/probe-engine`
- `build/TunnelScope.app/Contents/Resources/static/`
- `build/TunnelScope.app/Contents/Resources/TunnelScope.icns`
- `build/TunnelScope.app/Contents/Info.plist`

The committed app icon lives at `assets/app-icon/TunnelScope.icns`; packaging fails clearly if it is missing. To regenerate it:

```bash
python3 -m pip install pillow numpy
python3 scripts/generate-app-icon.py
```

The package script intentionally stops at an unsigned local app bundle. For distribution, sign and notarize with your own Developer ID, for example:

```bash
codesign --force --deep --options runtime \
  --entitlements TunnelScopeApp/TunnelScope.entitlements \
  --sign "Developer ID Application: NAME" \
  build/TunnelScope.app

xcrun notarytool submit build/TunnelScope.zip --keychain-profile PROFILE --wait
xcrun stapler staple build/TunnelScope.app
```

Create the zip for notarization with a tool that preserves the app bundle metadata, such as `ditto -c -k --keepParent build/TunnelScope.app build/TunnelScope.zip`.

### Entitlements

`TunnelScopeApp/TunnelScope.entitlements` contains the sandbox/network/JIT entitlements used for signing the packaged app:

- `com.apple.security.app-sandbox` — app sandbox
- `com.apple.security.network.client` — outbound probes
- `com.apple.security.network.server` — local diagnostic HTTP server
- `com.apple.security.cs.allow-jit` — required by browser automation/runtime components

The local package script does not codesign by default. Unsigned/ad-hoc local builds may trigger macOS Privacy & Security warnings, especially when Chrome tests launch/control an installed Chrome executable through Playwright.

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

Some tests and probes require network access or Chrome installation. Network-dependent probes may be skipped or lower confidence when unavailable.

---

## Privacy & Security

TunnelScope is local-first. Some probes call configured external diagnostic providers, such as IP and DNS observation providers, when those probes are enabled. External providers can be disabled for lower-confidence local-only heuristics.

- **External IP providers:** the IP probe may call `ipinfo.io` and `ip-api.com` to observe the public IP, ASN, organization, and geolocation visible from this machine.
- **DNS leak providers:** the default DNS leak provider is `ip-api` EDNS. TunnelScope requests a nonce hostname under `edns.ip-api.com` so the provider can report which recursive resolver handled the lookup.
- **Local-only mode:** when IP and DNS external providers are disabled, TunnelScope uses local resolver, route, and interface information for those checks. Local-only DNS results are lower confidence and reported as suspected local heuristics, not confirmed external DNS observations.
- **WebRTC STUN:** Chrome WebRTC tests may contact Google's public STUN server at `stun:stun.l.google.com:19302` to collect ICE candidates. WebRTC tests are enabled separately from IP/DNS external diagnostic providers, so this STUN request may occur even when IP and DNS external providers are disabled. Disable WebRTC tests to avoid the Google STUN request.
- **Chrome automation:** browser and WebRTC probes launch an installed Google Chrome executable through Playwright with an isolated temporary profile. macOS may show automation/App Management privacy prompts for unsigned local builds.
- **No persistent storage:** each scan is independent; reports are transient unless you explicitly save/share them.
- **No content access:** TunnelScope does not attempt to bypass geo-restrictions or access streaming service content. It only collects diagnostic network and browser metadata.

See [TunnelScope Provider Privacy Notes](docs/provider-privacy.md) for provider-specific notes.

---

## License

MIT License. See [LICENSE](LICENSE).

---

## Contributing

- Current v1 architecture/design: [docs/superpowers/specs/2026-05-25-architecture-aligned-v1-remediation-design.md](docs/superpowers/specs/2026-05-25-architecture-aligned-v1-remediation-design.md)
- Original design notes: [docs/superpowers/specs/2026-05-25-vpn-leak-detector-design.md](docs/superpowers/specs/2026-05-25-vpn-leak-detector-design.md)
- Implementation plans/task notes live under [docs/superpowers/plans/](docs/superpowers/plans/).

---

## ADRs

| ADR | Decision |
|-----|----------|
| ADR 001 | Go backend + SwiftUI frontend over pure Swift |
| ADR 002 | Playwright + installed Chrome over bundled Chromium |
| ADR 003 | Evidence-first correlation (raw evidence separate from findings) |
