# TunnelScope Provider Privacy Notes

TunnelScope is local-first, but some probes intentionally call external diagnostic providers when enabled.

## External IP Providers

The IP probe may call `ipinfo.io` and `ip-api.com` to observe the public IP, ASN, organization, and geolocation visible from this machine.

## DNS Leak Providers

The default DNS leak provider is `ip-api` EDNS. TunnelScope requests a nonce hostname under `edns.ip-api.com` so the provider can report which recursive resolver handled the lookup.

The free `ip-api` endpoint uses HTTP, disallows commercial use, and has no production SLA. Disable external providers for local-only heuristic mode.

## Local-Only Mode

When external providers are disabled, TunnelScope uses local resolver, route, and interface information. Local-only DNS results are lower confidence and are reported as suspected local heuristics, not confirmed external DNS observations.
