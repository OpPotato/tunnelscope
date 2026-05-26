# TunnelScope Provider Privacy Notes

TunnelScope is local-first, but some probes intentionally call external diagnostic providers when enabled.

## External IP Providers

The IP probe may call `ipinfo.io` and `ip-api.com` to observe the public IP, ASN, organization, and geolocation visible from this machine.

## DNS Leak Providers

The default DNS leak provider is `ip-api` EDNS. TunnelScope requests a nonce hostname under `edns.ip-api.com` so the provider can report which recursive resolver handled the lookup.

The free `ip-api` endpoint uses HTTP, disallows commercial use, and has no production SLA. Disable external providers for local-only heuristic mode.

## WebRTC STUN Providers

Chrome WebRTC tests may contact Google's public STUN server at `stun:stun.l.google.com:19302` to collect ICE candidates. WebRTC tests are enabled separately from IP/DNS external diagnostic providers, so this STUN request may occur even when IP and DNS external providers are disabled. Disable WebRTC tests to avoid the Google STUN request.

## Local-Only Mode

When IP and DNS external providers are disabled, TunnelScope uses local resolver, route, and interface information for those checks. Local-only DNS results are lower confidence and are reported as suspected local heuristics, not confirmed external DNS observations. WebRTC STUN is controlled separately by disabling WebRTC tests.
