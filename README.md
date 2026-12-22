# obot-cve — OBT-SSRF-02 proof pack (v2.3)

CVE/disclosure pack for a confirmed SSRF egress-guard bypass in
[obot-platform/obot](https://github.com/obot-platform/obot): RFC 6598 shared
address space (`100.64.0.0/10`, the default Tailscale range and CGNAT space) is
not classified as non-public, so it passes the `BlockPrivateIP` guard on remote
MCP servers and OAuth discovery.

Verified against `obot-platform/obot` @
`ab950ea6ee95748c640a97f0e4adeea7f9e9a024` (2026-12-04), Go 1.27.4.

> Status: **CONFIRMED** — address bypass, a real connection to a controlled
> `100.64.0.1` listener, the real OAuth debugger handler returning the internal
> response body, and the real API wrapper writing it as HTTP 500. Submitted to
> VulnCheck, which handles vendor contact. See
> [Disclosure status](#disclosure-status).

> **Reported to Obot (2026-12-22):** GitHub private advisory
> [GHSA-vmff-xvmw-px7c](https://github.com/obot-platform/obot/security/advisories/GHSA-vmff-xvmw-px7c)
> is in `triage`, Medium, unpublished, no CVE ID yet.

> **Latest release re-test (2026-12-22) — v0.30.0 is still vulnerable:**
> the live Power User proof was re-run on the latest release (v0.30.0,
> commit `ca94829921ed04c79d2a3d4975111ec943802503`, Go 1.27.5). The Power
> User created a remote entry at `http://100.64.0.1:18999/mcp` and received the
> listener's HTTP 500 body `OBT-SSRF-02-LIVE-INTERNAL-BODY-9d4e7c2a` verbatim
> in the HTTP 400 API response. `127.0.0.1` and `10.0.0.1` were rejected in the
> same run. `pkg/safehttp/ip.go` on v0.30.0 still has no `100.64.0.0/10` check.
> Evidence:
> [`evidence/cgnat-live-v0300-http-proof.txt`](evidence/cgnat-live-v0300-http-proof.txt).
> This satisfies Obot's policy request to test against the latest release.

> **Update (2026-12-20) — authoritative supplement:** see
> [`submission/vulncheck-v0291-poweruser/README.md`](submission/vulncheck-v0291-poweruser/README.md).
> A live v0.29.1 run shows that a **Power User** (no Admin/Owner) can trigger
> the response-returning SSRF. The supplement also records a hardened-build
> control and a separate-container reproduction. Statements in this historical
> v2.3 snapshot that say both scenarios require Admin/Owner, that no live Obot
> deployment was tested, or that the OAuth debugger path is primary are
> superseded by the supplement. The recorded 6.8 score is kept provisional
> pending CNA review. Detailed chronology:
> [`submission/vulncheck-v0291-poweruser/TIMELINE.md`](submission/vulncheck-v0291-poweruser/TIMELINE.md).

## Why this is not a duplicate

Obot has already published two SSRF advisories, both fixed in v0.27.0, and this
finding reproduces **on v0.27.0**. Duplicate classification is therefore the main
risk to this report, and the distinctions are stated before anything else:

- **A different root cause, not another enumerated form.** GHSA-r3m3-5rmh-h3fm
  fixed specific address forms (unspecified, IPv6 transition, registry icon
  fetch). The classifier still does not treat the RFC 6598 special-purpose range
  `100.64.0.0/10` as non-public; that is a missing *class*, not a form the
  advisory listed. Nothing in that fix adds a shared-address check.
- **It survives the release that fixed both advisories.** The same request is
  reproduced on v0.26.0, v0.26.3 and **v0.27.0**, and on `ab950ea6`
  ([version matrix](evidence/version-matrix.txt)). An advisory that was fixed in
  v0.27.0 cannot cover behavior that still works in v0.27.0.
- **A different sink and a stronger impact.** GHSA-r3m3's demonstrated impact
  was blind (`C:L`, 4.1). This report has a non-blind read: the internal
  endpoint's response body is returned through the OAuth debugger and written
  into the HTTP 500 response (`C:H`, 6.8).
- **A different fix.** The patch changes one classifier predicate
  (`safehttp.IsPrivate`), not an OAuth endpoint or client. Accepting it is
  accepting a separate bug.
- **GHSA-57qx-69p6-3w3g is further away still.** Its fix guarded the OAuth token
  client. This path uses the shared egress guard for metadata discovery and
  dynamic client registration, which that fix did not change.

| | GHSA-r3m3 (4.1) | GHSA-57qx (7.6) | This report (6.8) |
|---|---|---|---|
| Root cause | enumerated address forms | unguarded token client | `100.64.0.0/10` not classified non-public |
| Fixed in | v0.27.0 | v0.27.0 | not fixed (patch supplied) |
| Works on v0.27.0 | no | no | **yes, proven** |
| Disclosure | blind (registry fetch) | error-body via token endpoint | non-blind DCR body via debugger API |

If a maintainer still considers part of this covered, the correct resolution is
a cross-referenced variant, not a duplicate: the distinct predicate and the
v0.27.0 reproduction are the basis for that. The full comparison, including why
releases before v0.26.0 are neither claimed vulnerable nor declared unaffected,
is in [Duplicate analysis](#duplicate-analysis).

## Contents

- [Why this is not a duplicate](#why-this-is-not-a-duplicate)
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
- [Hardening patch](#hardening-patch)
- [Report metadata](#report-metadata)
- [Disclosure status](#disclosure-status)
- [License](#license)

## Timeline

| UTC | Event | Proof |
|---|---|---|
| 2026-12-06 | Static audit of `pkg/safehttp`, `pkg/mcp/manager.go`, `pkg/mcp/oauth.go` at `ab950ea6` | [source snippets](evidence/source_snippets.txt) |
| 2026-12-06 | Runtime PoC: `ValidateURL` allows `100.64.0.1` / `100.127.255.254` with all egress blocks enabled | [poc output](evidence/poc-output.txt) · [test](pocs/cgnat_bypass_test.go) |
| 2026-12-06 | End-to-end: production `strictEgressClient` connects to a listener on `100.64.0.1`; discovery and DCR bodies reflected | [vulnerable run](evidence/e2e-vulnerable.txt) · [test](pocs/egress_proof_test.go) |
| 2026-12-06 | Version matrix: `pkg/safehttp` chokepoint absent through v0.25.0 (older egress code not tested); vulnerable v0.26.0, v0.26.3, v0.27.0 and `ab950ea6` | [matrix](evidence/version-matrix.txt) |
| 2026-12-06 | Duplicate-scope check against obot advisories/issues | [duplicate analysis](#duplicate-analysis) |
| 2026-12-06 | Hardening patch v2 verified; same e2e calls refused before connecting | [hardening output](evidence/hardening-test-output.txt) · [hardened run](evidence/e2e-hardened.txt) |
| 2026-12-06 | API-handler proof: the real `RegisterOAuthDebuggerClient` makes the POST under `DisallowPrivateIPMCP=true`, and `Server.Wrap` writes the internal body as HTTP 500 | [handler run + serializer](evidence/api-handler-e2e.txt) · [handler test](pocs/oauth_debugger_api_test.go) · [serializer test](pocs/server_error_serialization_test.go) |
| 2026-12-06 20:31 | Submitted to VulnCheck under reference `3e258073-b466-489e-a8e1-b75df939d105`; VulnCheck handles vendor contact | [contact log](disclosure/contact-log.md) |
| 2026-12-22 | Upstream re-check: `main` `2b9c255a` still has no RFC 6598 `100.64.0.0/10` classification in `pkg/safehttp/ip.go`; `IsPrivate(100.64.0.1)` and `(100.127.255.254)` remain false in Go. Unfixed. Static check only. | [`evidence/upstream_status_20261222.txt`](evidence/upstream_status_20261222.txt) |
| 2026-12-22 | **Latest release v0.30.0 live re-test:** Power User (role 128) creates entry at `http://100.64.0.1:18999/mcp`; OAuth preview returns listener's HTTP 500 body `OBT-SSRF-02-LIVE-INTERNAL-BODY-9d4e7c2a` verbatim in HTTP 400. `127.0.0.1` and `10.0.0.1` rejected. Still vulnerable. | [`evidence/cgnat-live-v0300-http-proof.txt`](evidence/cgnat-live-v0300-http-proof.txt) |
| 2026-12-22 | **Reported to Obot via GitHub private advisory:** [GHSA-vmff-xvmw-px7c](https://github.com/obot-platform/obot/security/advisories/GHSA-vmff-xvmw-px7c), state `triage`, severity Medium (unpublished, no CVE ID yet) | [GHSA-vmff-xvmw-px7c](https://github.com/obot-platform/obot/security/advisories/GHSA-vmff-xvmw-px7c) |
| 2026-12-22 19:54 | Follow-up comment sent to maintainers on the advisory: v0.30.0 latest-release re-test, scope question on RFC 6598 route, and prior VulnCheck submission | [comment](https://github.com/obot-platform/obot/security/advisories/GHSA-vmff-xvmw-px7c#advisory-comment-468851) |

## Vulnerabilities found

| ID | Vulnerability | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| OBT-SSRF-02 | SSRF egress-guard bypass via RFC 6598 `100.64.0.0/10` (CGNAT / Tailscale) | Medium | 6.8 `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N` | Confirmed end-to-end (Scenario B); submitted to VulnCheck |

Two scenarios share the root cause. **Scenario A** is blind reachability.
**Scenario B** is the non-blind DCR read and is the scored one. Both require
`admin` or `owner` in the default rules; no lower-privilege variant is claimed.

## The bug, simply

Obot tries to stop users from pointing a remote MCP server at internal
addresses. Its checks cover loopback, RFC1918, ULA, link-local, cloud metadata
and IPv6 transition forms, but not the `100.64.0.0/10` shared range. Go's
`net.IP.IsPrivate` returns false for that range, and Obot's `IsPrivate` is
exactly that call. A URL like `http://100.64.0.1:8080` is therefore accepted
with `DisallowPrivateIPMCP=true` (the default), and Obot connects.

`100.64.0.0/10` is reserved shared address space, used by carrier-grade NAT
networks and overlay networks such as Tailscale. Where the Obot server has
routes into such a network, the bypass exposes otherwise restricted services.

## Attack path

```text
Scenario A — blind (admin or instance owner)
  -> registers remote MCP server
  -> URL http://100.64.x.y:<port> (or hostname resolving there)
  -> ValidateRemoteMCPURL: IsLoopback=false, IsPrivate=false, IsLinkLocal=false
  -> safehttp dialer: BlockPrivateIP -> IsPrivate=false -> allowed
  -> Obot connects: MCP initialize, OAuth metadata discovery, DCR

Scenario B — non-blind, scored (same admin/owner principal):
  -> attacker's public authorization-server metadata names
     registration_endpoint = http://100.64.x.y:<port>/internal
  -> that user starts the OAuth debugger for the server
  -> Obot POSTs to the internal endpoint through the guarded client
  -> internal 5xx body is returned in the API error (server.go:519-535)
```

## Potential harm

- **Confidentiality (confirmed):** internal non-2xx response bodies are returned
  to the authenticated administrator/owner through the OAuth debugger's DCR
  error. The internal metadata-discovery body is also embedded in the controller
  error (`pkg/mcp/oauth.go:1162-1166`), which is logged rather than returned.
- **Blind SSRF:** arbitrary `100.64/10` host/port reachability, repeatable.
- **No integrity claim:** the internal POST body is Obot's generated client
  registration document, not an arbitrary attacker-chosen payload. The
  destination is attacker-chosen; the body is not.
- **Scope:** defeats an explicit, default-on control
  (`DisallowPrivateIPMCP=true`) in deployments that route `100.64/10`
  internally (Tailscale is the common self-hosted case).
- No cloud metadata access: `100.100.100.200` is explicitly blocked and
  `169.254.169.254` is link-local; no IAM credential theft is claimed.

## Affected

- `obot-platform/obot` @ `ab950ea6ee95748c640a97f0e4adeea7f9e9a024` (2026-12-04)
- Latest release **v0.30.0** (`ca94829921ed04c79d2a3d4975111ec943802503`) —
  confirmed vulnerable by a live Power User run on 2026-12-22
  ([proof](evidence/cgnat-live-v0300-http-proof.txt))
- `pkg/safehttp` first appears in **v0.26.0**. Confirmed vulnerable:
  v0.26.0, v0.26.3, v0.27.0, `ab950ea6`, and v0.30.0. v0.25.0 and earlier do
  not contain the package. v0.27.0 is the fix release for GHSA-r3m3-5rmh-h3fm;
  this gap survives it.
- Deployments where `100.64.0.0/10` routes to internal services (Tailscale,
  CGNAT, overlay networks). Deployments without such a route are not impacted in
  practice.

Raw results: [version matrix](evidence/version-matrix.txt).

## Severity

- **Medium 6.8** — Scenario B: `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N`.
  `PR:H` is verified: the debugger routes are under `/api/mcp-servers/`, which is
  in `adminAndOwnerRules` (`pkg/api/authz/authz.go:41-55`) and granted only to
  the `admin` and `owner` groups (`:372-374`). `C:H` is supported by the
  confirmed handler-level DCR body reflection. `UI:N` because the attacker and
  the debugger operator are the same principal, calling the endpoint directly;
  a deployment requiring a second administrator to act would be `UI:R`.
- Blind-only Scenario A (if the body reflection is rejected):
  `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:N/A:N` = **4.1 Medium**, the same
  vector as GHSA-r3m3.
- No `PR:L` score is claimed: no configuration was demonstrated in which a
  lower-privileged principal can invoke the scored path.

## What is proven

| Level | Evidence | Result |
|---|---|---|
| Address classification | `pocs/cgnat_bypass_test.go` | `100.64.0.1` and `100.127.255.254` allowed; `10.0.0.1` and metadata blocked |
| Real outbound connection | `pocs/egress_proof_test.go`, listener on `100.64.0.1` | 1 hit on the controlled listener through `strictEgressClient` |
| Attacker-readable body | `pocs/egress_proof_test.go`, DCR path | Internal body `OBT-SSRF-02-INTERNAL-BODY-9f3c7a` returned in the registration error |
| Real handler + API response | `pocs/oauth_debugger_api_test.go` + `pocs/server_error_serialization_test.go` | The real handler POSTs to `100.64.0.1` under `DisallowPrivateIPMCP=true` and returns the body; the real `Server.Wrap` writes it as HTTP 500 |
| Version scope | `evidence/version-matrix.txt` | `pkg/safehttp` chokepoint absent ≤ v0.25.0; vulnerable v0.26.0, v0.26.3, v0.27.0, `ab950ea6` |
| Fix effectiveness | `evidence/e2e-hardened.txt` | Same calls refused before connecting; 0 hits |

Not proven: a live Obot deployment with a real HTTP API request and a real
Tailscale peer, and any specific response-size limit. No live deployment was
built; the handler runs in-process with the production egress policy, and the
API serialization is exercised separately through the real server wrapper.

## Duplicate analysis

| Advisory | What it covers | Relationship |
|---|---|---|
| GHSA-r3m3-5rmh-h3fm (4.1) | SSRF bypasses: unspecified addresses, IPv6 transition addresses, registry icon fetch; fixed v0.27.0 | Different gap; **survives the fix** (proven at v0.27.0). Incomplete-fix variant. |
| GHSA-57qx-69p6-3w3g (7.6) | SSRF via OAuth token endpoint: attacker-controlled token endpoint, unrestricted client, error-body disclosure; fixed v0.27.0 | Different root cause and path. That fix guarded the token client; this is a classifier gap in the shared egress guard used by metadata discovery/DCR, still present in v0.27.0. |
| GHSA-jgh3-fggc-mcpm | Original remote-MCP SSRF: validation missing entirely | Predates `pkg/safehttp`; not applicable to v0.26.0+. |

A repository search found no public obot advisory or issue describing this
vector; the only `100.64` match is an unrelated OpenAPI schema PR (#8062), and
`CGNAT` has no matches. A maintainer may still fold this into an existing SSRF
advisory; the v0.27.0 survival evidence is the basis for treating it as a
separate incomplete fix.

## Repo layout

- `README.md` — this file
- `cve-submission/advisory.md` — paste-ready advisory
- `cve-submission/attack-path-simple.md` — plain-language narrative
- `cve-submission/attacker-cost.md` — effort/exposure analysis
- `cve-submission/range-verification.txt` — version scope and test notes
- `cve-submission/MANIFEST.txt` — submission file list
- `pocs/cgnat_bypass_test.go` — classifier PoC (drop into `pkg/safehttp/`)
- `pocs/cgnat_check.go` — standalone `net.IP` classifier check
- `pocs/egress_proof_test.go` — end-to-end PoC (drop into `pkg/mcp/`)
- `pocs/oauth_debugger_api_test.go` — real OAuth debugger handler PoC (drop into `pkg/api/handlers/`)
- `pocs/server_error_serialization_test.go` — API error-body capture (drop into `pkg/api/server/`)
- `pocs/README.md` — PoC run instructions
- `evidence/poc-output.txt` — classifier test output
- `evidence/e2e-vulnerable.txt` — end-to-end vulnerable run
- `evidence/e2e-hardened.txt` — same calls against the patched tree
- `evidence/api-handler-e2e.txt` — real handler + serializer runs (vulnerable and hardened)
- `evidence/version-matrix.txt` — release-by-release results
- `evidence/hardening-test-output.txt` — fresh `-count=1` patch verification
- `evidence/source_snippets.txt` — line-numbered vulnerable code and API sink
- `evidence/engagement-sha256.txt` — hashes from the engagement dir
- `evidence/cgnat-live-v0291-http-proof.txt` — live v0.29.1 Power User proof
- `evidence/cgnat-live-v0291-bridge-proof.txt` — live v0.29.1 separate-container proof
- `evidence/cgnat-live-v0300-http-proof.txt` — live v0.30.0 Power User proof (latest release re-test, 2026-12-22)
- `hardening/` — patch and apply instructions
- `disclosure/contact-log.md` — submission reference and status
- `submission/` — VulnCheck/MITRE staging (not yet used)

## Reproduce

Classifier PoC:

```bash
git clone https://github.com/obot-platform/obot.git /tmp/obot
cd /tmp/obot && git checkout ab950ea6ee95748c640a97f0e4adeea7f9e9a024
cp /path/to/obot-cve/pocs/cgnat_bypass_test.go pkg/safehttp/
GOTOOLCHAIN=go1.27.4 go test -run TestCGNATBypass -v ./pkg/safehttp
```

End-to-end (Linux; the `ip addr` commands run as root):

```bash
cp /path/to/obot-cve/pocs/egress_proof_test.go pkg/mcp/
ip addr add 100.64.0.1/32 dev lo
OBOT_E2E_MODE=vulnerable GOTOOLCHAIN=go1.27.4 \
  go test -count=1 -v ./pkg/mcp -run TestE2EVulnerable
ip addr del 100.64.0.1/32 dev lo
```

Expected: both tests report a listener hit and the internal body in the error.

Real handler and API response:

```bash
cp /path/to/obot-cve/pocs/oauth_debugger_api_test.go pkg/api/handlers/
cp /path/to/obot-cve/pocs/server_error_serialization_test.go pkg/api/server/
ip addr add 100.64.0.1/32 dev lo
OBOT_E2E_MODE=vulnerable GOTOOLCHAIN=go1.27.4 \
  go test -count=1 -v ./pkg/api/handlers -run TestE2EOAuthDebuggerSharedAddress
GOTOOLCHAIN=go1.27.4 go test -count=1 -v ./pkg/api/server -run TestServerWrapSerializesDebuggerErrorBody
ip addr del 100.64.0.1/32 dev lo
```

Apply the patch and run `OBOT_E2E_MODE=hardened ... -run TestE2EHardenedSharedAddress`
to see the calls refused before connecting.

## Hardening patch

[`hardening/0001-egress-shared-address.patch`](hardening/0001-egress-shared-address.patch)
applies cleanly to `ab950ea6`. It closes the finding and the metadata-URL
widening:

- `pkg/safehttp/ip.go`: `IsPrivate` also matches RFC 6598 `100.64.0.0/10`
  (including NAT64/6to4/Teredo embeddings). `cloudMetadataIPs` gains the current
  OCI IPv6 endpoint `fd00:c1::a9fe:a9fe`; `192.0.0.192` is kept and documented as
  the legacy Oracle Cloud Infrastructure Classic endpoint.
- `pkg/mcp/oauth.go`: a challenge's `resource_metadata` URL may not downgrade
  HTTPS to HTTP, and may not carry credentials or an empty host.
- New tests in `pkg/safehttp/ip_test.go` and `pkg/mcp/egress_hardening_test.go`.

Proof: [`evidence/hardening-test-output.txt`](evidence/hardening-test-output.txt)
and [`evidence/e2e-hardened.txt`](evidence/e2e-hardened.txt). The full
`pkg/safehttp` suite, the new `pkg/mcp` tests, and the
`TestOAuth|TestDiscover|TestProtectedResource|TestResourceMetadata|TestClient`
regression selection all pass with `-count=1`.

## Report metadata

| Field | Value |
|---|---|
| Target | `obot-platform/obot` |
| Repository | <https://github.com/obot-platform/obot> |
| Commit | `ab950ea6ee95748c640a97f0e4adeea7f9e9a024` (2026-12-04) |
| Go | go1.27.4 linux/amd64 (module requires go 1.27) |
| Engagement dir | `~/BugBounty/obot/20261206/185419` |
| Generated (UTC) | 2026-12-06 |
| Scope | Static audit, package-level and end-to-end harness against a controlled listener; no live Obot deployment |
| Status | FINAL v2.2 — bypass, connection, real-handler DCR body reflection and API serialization confirmed; version scope and admin/owner privilege verified |
| Disclosure | Submitted to VulnCheck 2026-12-06 (ref `3e258073-b466-489e-a8e1-b75df939d105`) |

## Disclosure status

Submitted to VulnCheck on 2026-12-06 (reference
`3e258073-b466-489e-a8e1-b75df939d105`), which handles contact with the vendor.
No direct vendor contact was made. See
[`disclosure/contact-log.md`](disclosure/contact-log.md).

## License

MIT — see [LICENSE](LICENSE).

## Revision history

- **2026-12-22:** re-ran the live Power User proof on the latest release
  **v0.30.0**; the response-body SSRF still works. Added
  `evidence/cgnat-live-v0300-http-proof.txt`, updated the timeline and
  affected-version list, and refreshed the checksum manifest. Also added a
  static re-check of `main` `2b9c255a`.
- **Supplement (2026-12-20):** added the v0.29.1 Power User live proof, the
  hardened-build control, the separate-container reproduction, and a
  consolidated timeline under `submission/vulncheck-v0291-poweruser/`. This
  root README keeps its historical v2.3 content and adds a pointer notice at
  the top.
- **v2.3 (2026-12-06):** post-submission snapshot. Records the VulnCheck
  reference (`3e258073-b466-489e-a8e1-b75df939d105`), adds the up-front
  "Why this is not a duplicate" section, and sets the repository topics. No
  evidence or patch changes.
- **v2.2 (2026-12-06):** documentation-only. Split the finding into Scenario A
  (blind) and Scenario B (non-blind, scored), reconciled every document to the
  verified `admin`/`owner` privilege, removed the unvalidated `PR:L` 7.7 score,
  and stated the `UI:N` rationale (attacker and debugger operator are the same
  principal). No evidence or patch changes.
- **v2.1 (2026-12-06):** closed the API-handler evidence gap: a test drives the
  real `RegisterOAuthDebuggerClient` under `DisallowPrivateIPMCP=true`, and a
  second captures the real `Server.Wrap` response. Verified `PR:H` from the authz
  rules (`admin`/`owner`), removed the arbitrary-POST/integrity claim, and
  documented the attacker-influenced metadata chain and Obot-generated payload.
- **v2 (2026-12-06):** added the end-to-end proof (real `100.64.0.1` listener,
  body reflection, API serialization), the v0.26.0–v0.27.0 version matrix,
  explicit GHSA-57qx comparison, corrected Oracle metadata documentation and
  OCI IPv6 coverage, and narrowed the metadata-discovery claim to log exposure.
- **v2 double-check pass:** recomputed the CVSS vectors (6.8 / 7.7 / 4.1, not
  5.6 / 7.4; the `PR:L` 7.7 was later withdrawn in v2.2), clarified that only the
  `pkg/safehttp` chokepoint is absent before v0.26.0 (older egress code untested),
  and verified the public-advisory search claim.
- **v1 (2026-12-06):** classifier PoC, duplicate analysis, first hardening patch.
