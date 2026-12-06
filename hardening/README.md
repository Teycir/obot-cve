# Hardening patch — OBT-SSRF-02

`0001-egress-shared-address.patch` applies to `obot-platform/obot` @
`ab950ea6ee95748c640a97f0e4adeea7f9e9a024`.

```bash
git clone https://github.com/obot-platform/obot.git /tmp/obot
cd /tmp/obot
git checkout ab950ea6ee95748c640a97f0e4adeea7f9e9a024
git apply /path/to/hardening/0001-egress-shared-address.patch
GOTOOLCHAIN=go1.27.4 go test -count=1 ./pkg/safehttp
GOTOOLCHAIN=go1.27.4 go test -count=1 ./pkg/mcp \
  -run 'TestValidateRemoteMCPURLBlocksSharedAddressSpace|TestResourceMetadataURLsRejectHTTPSDowngrade|TestOAuth'
```

## What it changes

1. **`pkg/safehttp/ip.go` — RFC 6598 shared address space.**
   `IsPrivate` now also matches `100.64.0.0/10` via a new `sharedAddressSpace`
   CIDR. Because the check goes through `anyIP`, IPv6 transition forms that
   embed a shared address (NAT64, 6to4, Teredo, IPv4-compatible) are blocked
   too. `IsPrivate` backs `BlockPrivateIP` in the dialer and
   `ValidateRemoteMCPURL`, so the default `DisallowPrivateIPMCP=true` now
   rejects `100.64.x.x` and Tailscale peers.

2. **`pkg/safehttp/ip.go` — cloud metadata IPv6 coverage.**
   The current Oracle Cloud Infrastructure metadata endpoint,
   `fd00:c1::a9fe:a9fe`, joins `cloudMetadataIPs`, beside AWS's
   `fd00:ec2::254` and Alibaba's `100.100.100.200`. It is therefore blocked
   wherever link-local addresses are (`BlockLinkLocal`, on by default), even
   when an administrator allows private-network MCP servers. `192.0.0.192` is
   retained and documented as the **legacy** Oracle Cloud Infrastructure
   Classic endpoint; OCI's documented current IPv4 endpoint
   (`169.254.169.254`) is link-local and needs no entry.

3. **`pkg/mcp/oauth.go` — attacker-chosen `resource_metadata`.**
   A metadata URL taken from the server's `WWW-Authenticate` challenge may no
   longer downgrade an HTTPS MCP server to HTTP, and must name a host without
   embedded credentials. HTTP-to-HTTP (development, tunnels) is unchanged.

4. **Tests.** Shared-space and embedded-transition cases, boundary cases,
   OCI IPv4/IPv6 metadata cases, a `ValidateURL` test, a full
   `ValidateRemoteMCPURL` test, and the metadata-URL scheme tests in
   `pkg/mcp/egress_hardening_test.go`. One existing test
   (`TestOAuthDiscoveryRefusesLocalMetadataWithStrictClient`) now accepts either
   refusal, because the downgrade check fires before the dialer; it still
   requires an error and still never fetches the loopback URL.

## End-to-end check

With the patch applied, `pocs/egress_proof_test.go` in `pkg/mcp/` must refuse the
shared-space calls before connecting:

```bash
ip addr add 100.64.0.1/32 dev lo    # as root
OBOT_E2E_MODE=hardened GOTOOLCHAIN=go1.27.4 \
  go test -count=1 -v ./pkg/mcp -run TestE2EHardenedSharedAddress
ip addr del 100.64.0.1/32 dev lo    # as root
```

Expected: `address 100.64.0.1 resolves to blocked private IP 100.64.0.1` and a
zero hit count on the listener. Captured in `evidence/e2e-hardened.txt`.

## Residual semantics

- With `AllowPrivateIPMCP=true`, shared-space destinations are allowed like
  other private networks; cloud metadata stays blocked because it is gated by
  `BlockLinkLocal` (`AllowLinkLocalMCP`), not `BlockPrivateIP`.
- The current OCI IPv6 endpoint is also unique-local, so `BlockPrivateIP`
  already refuses it; the dedicated metadata entry additionally covers the
  link-local-only configuration, matching the AWS IPv6 treatment.
- The patch does not change the set of allowed public destinations; `8.8.8.8`,
  `100.63.255.255` and `100.128.0.0` remain allowed (see the range-boundary
  test cases).
