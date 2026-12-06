# obot-cve — OBT-SSRF-02 proof pack

CVE/disclosure pack for a confirmed SSRF egress-guard bypass in
[obot-platform/obot](https://github.com/obot-platform/obot): RFC 6598 shared
address space (`100.64.0.0/10`, used by Tailscale and some cloud internal
networks) is not classified as non-public, so it passes the
`BlockPrivateIP` guard on remote MCP servers and OAuth discovery.

Verified against `obot-platform/obot` @
`ab950ea6ee95748c640a97f0e4adeea7f9e9a024` (2026-12-04).

> Status: **CONFIRMED (runtime PoC)** — not yet reported upstream. This pack is
> disclosure-ready; see [Disclosure status](#disclosure-status).

## Contents

- [Timeline](#timeline)
- [Vulnerabilities found](#vulnerabilities-found)
- [The bug, simply](#the-bug-simply)
- [Attack path](#attack-path)
- [Potential harm](#potential-harm)
- [Affected](#affected)
- [Severity](#severity)
- [What is proven](#what-is-proven)
- [Duplicate analysis](#duplicate-analysis)
- [Repo layout](#repo-layout)
- [Reproduce](#reproduce)
- [Report metadata](#report-metadata)
- [Disclosure status](#disclosure-status)
- [License](#license)

## Timeline

| UTC | Event | Proof |
|---|---|---|
| 2026-12-06 | Static audit of `pkg/safehttp`, `pkg/mcp/manager.go`, `pkg/mcp/oauth.go` at `ab950ea6` | [source snippets](evidence/source_snippets.txt) |
| 2026-12-06 | Runtime PoC: `ValidateURL` allows `100.64.0.1` / `100.127.255.254` with all egress blocks enabled | [poc output](evidence/poc-output.txt) · [test](pocs/cgnat_bypass_test.go) |
| 2026-12-06 | Duplicate-scope check against obot advisories/issues | [duplicate analysis](#duplicate-analysis) |
| — | Upstream report not yet submitted | [contact log](disclosure/contact-log.md) |

## Vulnerabilities found

| ID | Vulnerability | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| OBT-SSRF-02 | SSRF egress-guard bypass via RFC 6598 `100.64.0.0/10` (CGNAT / Tailscale) | Medium | 5.6 `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N` | Confirmed (runtime PoC); not submitted |
| — | Same vector with `PR:L` if remote-MCP registration is broadly granted | High | 7.4 `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` | Conditional |

## The bug, simply

Obot tries to stop users from pointing a remote MCP server at internal
addresses. Its checks cover loopback, RFC1918, ULA, link-local, cloud metadata
and IPv6 transition forms, but not the `100.64.0.0/10` shared range. Go's
`net.IP.IsPrivate` returns false for that range, and Obot's `IsPrivate` is
exactly that call. So a URL like `http://100.64.0.1:8080` is accepted even with
`DisallowPrivateIPMCP=true` (the default), and Obot connects.

`100.64.0.0/10` is the range Tailscale assigns to tailnet peers and is also used
for internal shared services by some clouds/carriers — precisely the networks
the guard is meant to protect.

## Attack path

```text
Power User registers remote MCP server
  -> URL http://100.64.x.y:<port> (or hostname resolving there)
  -> ValidateRemoteMCPURL: IsLoopback=false, IsPrivate=false, IsLinkLocal=false
  -> safehttp dialer: BlockPrivateIP -> IsPrivate=false -> allowed
  -> Obot connects: MCP initialize, OAuth metadata discovery/registration
  -> request reaches Tailscale peer / cloud shared-space service

readable variant:
  -> internal service answers OAuth metadata with 5xx + body
  -> oauth.go:1162-1166 returns "metadata endpoint returned server error: <code> - <body>"
```

## Potential harm

- **Confidentiality:** blind reachability of `100.64/10` services; non-blind
  reads where an internal endpoint returns a 5xx body through OAuth metadata
  discovery (up to 1 MiB) or a non-2xx body through dynamic client registration.
- **Integrity:** the registration POST can reach an attacker-chosen internal
  endpoint derived from discovered metadata.
- **Scope:** defeats an explicit, default-on security control
  (`DisallowPrivateIPMCP=true`) in deployments that route `100.64/10`
  internally (Tailscale is the common case for self-hosted Obot).
- No cloud metadata access: `100.100.100.200` is explicitly blocked; the impact
  is internal-network reachability, not IAM credential theft.

## Affected

- `obot-platform/obot` @ `ab950ea6ee95748c640a97f0e4adeea7f9e9a024` (2026-12-04)
- All releases carrying the `pkg/safehttp` chokepoint (v0.23.0 onward, including
  the v0.27.0 hardening in GHSA-r3m3-5rmh-h3fm / PR #8216)
- Deployments where `100.64.0.0/10` routes to internal services (Tailscale,
  some cloud shared-space networks). Deployments with no such route are not
  impacted in practice.

## Severity

- **Medium 5.6** — `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N`
  (Power User, matching Obot's prior SSRF advisories)
- **High 7.4** — same vector with `PR:L` if a deployment lets broader users add
  remote MCP servers
- **4.1** if treated as blind-only (`C:L`), matching GHSA-r3m3-5rmh-h3fm

## What is proven

With `Options{BlockLoopback: true, BlockPrivateIP: true, BlockLinkLocal: true}`:

```text
http://100.64.0.1/        err=<nil>      # allowed (bug)
http://100.127.255.254/   err=<nil>      # allowed (bug)
http://10.0.0.1/          blocked private IP
http://100.100.100.200/   blocked cloud metadata IP
```

Standalone classifier check: `net.IP.IsPrivate` is false for `100.64.0.1` and
`100.127.255.254`, true for `10.0.0.1`.

Not proven: a live end-to-end request to a real Tailscale peer (no live Obot
deployment was built). The bypass of the guard function Obot calls on every
path is proven at runtime.

## Duplicate analysis

GHSA-r3m3-5rmh-h3fm ("SSRF protection bypasses", CVSS 4.1) enumerates exactly
three bypasses: unspecified `0.0.0.0`/`::`, IPv6 transition addresses embedding
a blocked IPv4, and the unprotected registry icon fetch. `100.64.0.0/10` is not
mentioned, and PR #8216 adds no shared-address handling. No obot issue/PR
mentions `100.64` or CGNAT. This is an **incomplete-fix variant**, not a
described duplicate — though a maintainer may fold it into the existing
advisory. GHSA-jgh3-fggc-mcpm (the original remote-MCP SSRF) is also distinct:
it predates the chokepoint and concerns missing validation entirely.

## Repo layout

- `README.md` — this file
- `cve-submission/advisory.md` — paste-ready advisory
- `cve-submission/attack-path-simple.md` — plain-language narrative
- `cve-submission/attacker-cost.md` — effort/exposure analysis
- `cve-submission/range-verification.txt` — version scope and test notes
- `cve-submission/MANIFEST.txt` — submission file list
- `cve-submission/pocs/` — copies of the PoC
- `pocs/cgnat_bypass_test.go` — Go test (drop into `pkg/safehttp/`)
- `pocs/cgnat_check.go` — standalone `net.IP` classifier check
- `evidence/poc-output.txt` — captured test output
- `evidence/source_snippets.txt` — line-numbered vulnerable code
- `evidence/engagement-sha256.txt` — hashes from the engagement dir
- `disclosure/contact-log.md` — authoritative contact log (empty: not submitted)
- `submission/` — VulnCheck/MITRE staging (not yet used)

## Reproduce

```bash
git clone https://github.com/obot-platform/obot.git /tmp/obot
cd /tmp/obot && git checkout ab950ea6ee95748c640a97f0e4adeea7f9e9a024
cp /path/to/obot-cve/pocs/cgnat_bypass_test.go pkg/safehttp/
go test -run TestCGNATBypass -v ./pkg/safehttp
```

Expected: the test passes, logging `err=<nil>` for both `100.64.x` URLs and
blocked-address errors for the RFC1918 and metadata controls. Remove the test
file afterwards.

## Report metadata

| Field | Value |
|---|---|
| Target | `obot-platform/obot` |
| Commit | `ab950ea6ee95748c640a97f0e4adeea7f9e9a024` (2026-12-04) |
| Engagement dir | `~/BugBounty/obot/20261206/185419` |
| Generated (UTC) | 2026-12-06 |
| Scope | Static audit + package-level runtime PoC; no live deployment |
| Status | FINAL — guard bypass confirmed; end-to-end routing environment-dependent |
| Disclosure | Not submitted |

## Disclosure status

Not submitted. The finding is disclosure-ready; upstream contact has not been
made. See [`disclosure/contact-log.md`](disclosure/contact-log.md).

## License

MIT — see [LICENSE](LICENSE).

## Addendum — attacker-chosen metadata URL (2026-12-06)

`resource_metadata` in the MCP server's `WWW-Authenticate` challenge is used
verbatim (`pkg/mcp/oauth.go:663-667`), with no scheme or host restriction. That
gives an attacker an arbitrary internal URL and path for the guarded fetch,
rather than only the well-known discovery paths. It widens OBT-SSRF-02 but does
not escape the address classifier.

## Hardening patch

[`hardening/0001-egress-shared-address.patch`](hardening/0001-egress-shared-address.patch)
applies cleanly to `ab950ea6` (verified with `git apply --check`). It closes the
finding and the metadata-URL widening:

- `pkg/safehttp/ip.go`: `IsPrivate` also matches RFC 6598 `100.64.0.0/10`
  (including NAT64/6to4/Teredo embeddings), and `192.0.0.192` (Oracle Cloud
  IMDS) joins `cloudMetadataIPs`.
- `pkg/mcp/oauth.go`: a challenge's `resource_metadata` URL may not downgrade
  HTTPS to HTTP, and may not carry credentials or an empty host.
- New tests in `pkg/safehttp/ip_test.go` and `pkg/mcp/egress_hardening_test.go`.

Proof: [`evidence/hardening-test-output.txt`](evidence/hardening-test-output.txt).
`go test ./pkg/safehttp` passes, the new `pkg/mcp` tests pass, and the
OAuth/discovery regression selection (`TestOAuth|TestDiscover|TestProtectedResource|TestResourceMetadata|TestClient`)
passes. See [`hardening/README.md`](hardening/README.md) for apply instructions.
