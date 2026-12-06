# Hardening patch — OBT-SSRF-02

`0001-egress-shared-address.patch` applies to `obot-platform/obot` @
`ab950ea6ee95748c640a97f0e4adeea7f9e9a024`.

```bash
git clone https://github.com/obot-platform/obot.git /tmp/obot
cd /tmp/obot
git checkout ab950ea6ee95748c640a97f0e4adeea7f9e9a024
git apply /path/to/hardening/0001-egress-shared-address.patch
go test ./pkg/safehttp
go test ./pkg/mcp -run 'TestValidateRemoteMCPURLBlocksSharedAddressSpace|TestResourceMetadataURLsRejectHTTPSDowngrade|TestOAuth'
```

## What it changes

1. **`pkg/safehttp/ip.go` — RFC 6598 shared address space.**
   `IsPrivate` now also matches `100.64.0.0/10` via a new `sharedAddressSpace`
   CIDR. Because the check goes through `anyIP`, IPv6 transition forms that
   embed a shared address (NAT64, 6to4, Teredo, IPv4-compatible) are blocked
   too. `IsPrivate` backs `BlockPrivateIP` in the dialer and
   `ValidateRemoteMCPURL`, so the default `DisallowPrivateIPMCP=true` now
   rejects `100.64.x.x` and Tailscale peers.

2. **`pkg/safehttp/ip.go` — Oracle Cloud metadata.**
   `192.0.0.192` (OCI IMDS) is added to `cloudMetadataIPs`, beside AWS's
   `fd00:ec2::254` and Alibaba's `100.100.100.200`. It is blocked wherever
   link-local addresses are (`BlockLinkLocal`, on by default), even when an
   administrator allows private-network MCP servers.

3. **`pkg/mcp/oauth.go` — attacker-chosen `resource_metadata`.**
   A metadata URL taken from the server's `WWW-Authenticate` challenge may no
   longer downgrade an HTTPS MCP server to HTTP, and must name a host without
   embedded credentials. HTTP-to-HTTP (development, tunnels) is unchanged.

4. **Tests.** Shared-space and embedded-transition cases, OCI metadata cases,
   a `ValidateURL` test, a full `ValidateRemoteMCPURL` test, and the
   metadata-URL scheme tests in `pkg/mcp/egress_hardening_test.go`. One existing
   test (`TestOAuthDiscoveryRefusesLocalMetadataWithStrictClient`) now accepts
   either refusal, because the downgrade check fires before the dialer; it still
   requires an error and still never fetches the loopback URL.

## Residual semantics

- With `AllowPrivateIPMCP=true`, shared-space destinations are allowed like
  other private networks; cloud metadata stays blocked because it is gated by
  `BlockLinkLocal` (`AllowLinkLocalMCP`), not `BlockPrivateIP`.
- The patch does not change the set of allowed public destinations; `8.8.8.8`,
  `100.63.255.255` and `100.128.0.0` remain allowed (see the range-boundary
  test cases).
