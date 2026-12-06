# Affected software — OBT-SSRF-02 (VulnCheck submission)

## Product identification

| Field | Value |
|---|---|
| Vendor | `obot-platform` (GitHub organization) |
| Product | Obot |
| Repository | https://github.com/obot-platform/obot |
| Language / module | Go, `module github.com/obot-platform/obot` |
| Vulnerable component | `pkg/safehttp` (`IsPrivate`, used by `BlockPrivateIP` in `pkg/safehttp/client.go`) |
| Vulnerable feature | Remote MCP server egress and OAuth discovery / dynamic client registration |
| Affected releases | **v0.26.0, v0.26.3, v0.27.0** (inclusive range `>= 0.26.0, <= 0.27.0`) |
| Affected commit | `ab950ea6ee95748c640a97f0e4adeea7f9e9a024` (2026-12-04, `master` at time of research) |
| Fixed version | **None published** as of 2026-12-06; a candidate patch is in `hardening/0001-egress-shared-address.patch` |
| Severity | 6.8 Medium — `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N` |

## Version bounds

The chokepoint `pkg/safehttp` first appears in **v0.26.0**. It does not exist in
v0.22.1 or v0.25.0, which used different egress code; those releases were **not
tested for this vector** and are therefore neither claimed vulnerable nor
declared unaffected.

| Version | `pkg/safehttp` | Result for `http://100.64.0.1` with all blocks on |
|---|---|---|
| v0.22.1 (`352570eb`) | absent | not tested for this vector |
| v0.25.0 (`dc915890`) | absent | not tested for this vector |
| v0.26.0 (`2d2aaca9`) | present | allowed (vulnerable) |
| v0.26.3 (`9324ea6d`) | present | allowed (vulnerable) |
| v0.27.0 (`a6070110`) | present | allowed (vulnerable) |
| `ab950ea6` | present | allowed (vulnerable) |

Evidence: `evidence/version-matrix.txt`. Control addresses (`10.0.0.1`,
`100.100.100.200`) are blocked in every tested release, so the guard is active
and only the RFC 6598 classification is missing.

## CPE 2.3

No official CPE dictionary entry for Obot is known at the time of writing, so
these are proposals for assignment, not existing identifiers:

```text
cpe:2.3:a:obot-platform:obot:*:*:*:*:*:*:*:*
cpe:2.3:a:obot-platform:obot:0.26.0:*:*:*:*:*:*:*
cpe:2.3:a:obot-platform:obot:0.26.3:*:*:*:*:*:*:*
cpe:2.3:a:obot-platform:obot:0.27.0:*:*:*:*:*:*:*
```

If the catalog normalizes the vendor to the product name, the alternative form is
`cpe:2.3:a:obot:obot`. The Go module path
(`github.com/obot-platform/obot`) and the GitHub repository are the authoritative
product identifiers either way.

## Scope notes for the advisory

- Applies to self-hosted Obot deployments where `100.64.0.0/10` routes to
  internal services (Tailscale tailnets, carrier-grade NAT, overlay networks).
  Deployments without such a route are not impacted in practice.
- The scored non-blind path requires the `admin` or `owner` role, because the
  OAuth debugger routes are granted only to those groups
  (`pkg/api/authz/authz.go:41-55`, `:372-374`).
- Cloud metadata endpoints are not reachable through this gap
  (`100.100.100.200` is explicitly blocked; `169.254.169.254` is link-local).
- Existing advisories GHSA-r3m3-5rmh-h3fm and GHSA-57qx-69p6-3w3g were fixed in
  v0.27.0; this finding is reproduced **on** v0.27.0, so it is not covered by
  either.
