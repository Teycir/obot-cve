# OBT-SSRF-02 — resubmission: v0.29.1 live Power User response-body SSRF

Reference: VulnCheck submission `3e258073-b466-489e-a8e1-b75df939d105` (2026-12-06).

This supplement answers the triage objections with a live, unmodified
v0.29.1 deployment. It also restates the attack path priority: the Power User
workspace-preview path is now the primary finding; the Admin/Owner OAuth
debugger path from the original pack is secondary supporting evidence.

## Primary vs secondary attack path

1. **Primary (new): Power User workspace-preview response-body SSRF.**
   A Power User (role 128, no Admin/Owner) creates a remote MCP entry in their
   own PowerUserWorkspace and invokes the OAuth URL preview. Obot connects to
   `100.64.0.0/10` and returns the internal service's response body to the
   Power User in the HTTP error response. This satisfies the v0.29.1 threat
   model's stated in-scope condition for a Power User: the SSRF "returns the
   response body to the attacker".
2. **Secondary (original): Admin/Owner OAuth debugger DCR body reflection.**
   Kept as supporting evidence of the same classifier gap; it is not the
   primary triage path because it requires Admin/Owner.

## Objections and answers

1. **"Only Admin/Owner can reach the path."**
   No. On v0.29.1 a Power User (role 128, groups `power-user,basic,...`, no
   `admin` or `owner`) can:
   - create an editable remote MCP entry in their own PowerUserWorkspace via
     `POST /api/workspaces/{ws}/entries`;
   - trigger `POST /api/workspaces/{ws}/entries/{id}/generate-tool-previews/oauth-url?dryRun=true`.
   The route is in `GroupPowerUser` (`pkg/api/authz/resources.go:76-93`). The
   live run used that exact principal and session; `GET /api/mcp-tunnels` as the
   same user returned `403 forbidden`, proving no Admin/Owner role.

2. **"The prior demo was only unit tests on v0.27.0, not a running v0.29.1."**
   Reproduced on a clean build of tag `v0.29.1`
   (`2b72c13808df37b5a2e096b35399aba2c1882839`, Go 1.27.4) running as a normal
   HTTP server with SQLite and local authentication. No patches to the target.
   Transcripts:
   - `evidence/cgnat-live-v0291-http-proof.txt` (loopback-bound listener)
   - `evidence/cgnat-live-v0291-bridge-proof.txt` (separate service container
     on a custom Docker bridge whose subnet was explicitly configured as
     `100.64.0.0/24`; not a default Docker or default Obot network)

3. **"CGNAT/Tailscale bypass is non-default hardening."**
   `100.64.0.0/10` is RFC 6598 shared address space. Tailscale is one possible
   environment, but the relevant condition is whether the Obot host has a route
   into that range; this supplement does not claim that a default Obot or
   default Docker deployment has such a route. The classifier defect is real:
   with `BlockPrivateIP=true`, loopback and RFC1918 are rejected at entry
   creation in the same live run (`127.0.0.1`, `10.0.0.1`), while `100.64.0.1`
   is accepted because `net.IP.IsPrivate` returns false for RFC 6598. Whether a
   deployment with an RFC 6598 route is a legitimate affected configuration is
   the scope question below.

## Latest release re-test: v0.30.0 (2026-12-22)

The primary live proof was re-run on the latest release, **v0.30.0**
(`ca94829921ed04c79d2a3d4975111ec943802503`, Go 1.27.5, Linux amd64).
Result: **still vulnerable**. A Power User (role 128, groups
`power-user,basic,...`) created a remote entry at
`http://100.64.0.1:18999/mcp`, then called
`generate-tool-previews/oauth-url?dryRun=true`. The API returned HTTP 400
containing the listener's HTTP 500 body verbatim:
`OBT-SSRF-02-LIVE-INTERNAL-BODY-9d4e7c2a`. `127.0.0.1` and `10.0.0.1` were
rejected in the same run. `pkg/safehttp/ip.go` on v0.30.0 still has no RFC
6598 check (`IsPrivate` is only `anyIP(ip, net.IP.IsPrivate)`).
Transcript: `evidence/cgnat-live-v0300-http-proof.txt`.

## What the live runs prove

- **Non-blind:** the controlled service returns an HTTP 500 with body marker
  `OBT-SSRF-02-LIVE-INTERNAL-BODY-9d4e7c2a`; Obot returns that body verbatim to
  the Power User in the HTTP 400 response:
  `failed to check for MCP auth: ... metadata endpoint returned server error: 500 - OBT-SSRF-02-LIVE-INTERNAL-BODY-9d4e7c2a`.
- **Outbound connection:** listener logs show `POST /mcp` (`server/discover`),
  `GET /.well-known/oauth-protected-resource/mcp`, `POST /mcp` (`initialize`),
  then the metadata `GET` that yields the leaked body.
- **Separate service, not only loopback:** in the bridge run, the listener is a
  distinct container at `100.64.0.2:18999`, reached by the Obot host from
  `100.64.0.1` over the kernel route `100.64.0.0/24 dev br-...`. The bridge
  subnet was explicitly configured as `100.64.0.0/24`; this is not a default
  Docker or default Obot network.
- **Threat model condition met:** v0.29.1 `THREAT_MODEL.md` puts Power Users out
  of scope only unless the SSRF "returns the response body to the attacker";
  this does exactly that.
- **Fix control:** applying `hardening/0001-egress-shared-address.patch` makes
  the same Power User entry creation fail with `MCP server URL must not resolve
  to a private IP address: http://100.64.0.1:18999/mcp`; listener log stays at 0
  bytes.

## Remaining scope question: network prerequisite

The live runs require the Obot host to have a route into RFC 6598 shared
address space. The bridge run demonstrates this with a separate service on a
custom Docker bridge subnet explicitly configured as `100.64.0.0/24` (not a
default Docker or default Obot network), rather than a loopback bind. It proves
the network-level impact when RFC 6598 is routed; it does not prove that a
default deployment has such a route. This is the one remaining point that
VulnCheck must resolve.

Additional evidence that would strengthen this further, not yet captured: the
same reproduction against a documented, commonly deployed installation that
already has an RFC 6598 route (for example, a Tailscale-connected internal
service).

**Explicit question for VulnCheck:** Does the Power User response-returning
SSRF remain out of scope when the only deployment-specific prerequisite is that
the Obot host has a route to RFC 6598 shared address space (`100.64.0.0/10`)?
If yes, please state that the threat model treats any RFC 6598 route as
non-default hardening. If no, the finding meets the stated in-scope condition
and the Power User path is the primary scenario.

## Privilege / score reconciliation

The original `advisory.json` records **6.8 Medium** with
`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N`, reflecting the original
Admin/Owner path. That **6.8 score is kept provisional**; this supplement does
not assert a replacement score as established. The new Power User path changes
the privilege requirement, and the CNA should assess whether a Power User maps
to `PR:L` or `PR:H`. A `PR:L` mapping would imply a recalculation under the same
`C:H`/scope-changed assumptions, but no new score is claimed here. Until the CNA
confirms, 6.8 remains the recorded score.

## Timeline

- **2026-12-06** — Static audit of `pkg/safehttp`, `pkg/mcp/manager.go`,
  `pkg/mcp/oauth.go` at `ab950ea6` (`evidence/source_snippets.txt`).
- **2026-12-06** — Runtime PoC: `ValidateURL` allows `100.64.0.1` /
  `100.127.255.254` with all egress blocks enabled (`evidence/poc-output.txt`,
  `pocs/cgnat_bypass_test.go`).
- **2026-12-06** — End-to-end: production `strictEgressClient` connects to a
  listener on `100.64.0.1`; discovery and DCR bodies reflected
  (`evidence/e2e-vulnerable.txt`, `pocs/egress_proof_test.go`).
- **2026-12-06** — Version matrix: `pkg/safehttp` chokepoint absent through
  v0.25.0 (older egress code not tested); vulnerable v0.26.0, v0.26.3, v0.27.0
  and `ab950ea6` (`evidence/version-matrix.txt`).
- **2026-12-06** — Duplicate-scope check against obot advisories/issues.
- **2026-12-06** — Hardening patch v2 verified; same e2e calls refused before
  connecting (`evidence/hardening-test-output.txt`, `evidence/e2e-hardened.txt`).
- **2026-12-06** — API-handler proof: the real
  `RegisterOAuthDebuggerClient` makes the POST under
  `DisallowPrivateIPMCP=true`, and `Server.Wrap` writes the internal body as
  HTTP 500 (`evidence/api-handler-e2e.txt`,
  `pocs/oauth_debugger_api_test.go`, `pocs/server_error_serialization_test.go`).
- **2026-12-06T20:31Z** — original OBT-SSRF-02 submitted to VulnCheck under reference
  `3e258073-b466-489e-a8e1-b75df939d105`.
- **After 2026-12-06** — VulnCheck triage response raised three objections:
  Admin/Owner-only access; prior demo was unit tests on v0.27.0, not live v0.29.1;
  RFC 6598 route treated as non-default hardening.
- **2026-12-20** — live v0.29.1 Power User proof, hardened control, and
  separate-service bridge proof captured; this supplement prepared to answer
  those objections.
- **2026-12-22** — live Power User proof re-run on latest release v0.30.0;
  still vulnerable (`evidence/cgnat-live-v0300-http-proof.txt`).
- **Pending** — resubmission to VulnCheck.

See `submission/vulncheck-v0291-poweruser/TIMELINE.md` for the detailed table.

## Artifacts

- `evidence/cgnat-live-v0291-http-proof.txt` — full live transcript (identity,
  authz control, create entry, preview 400 + leaked marker, listener capture,
  127.0.0.1/10.0.0.1 controls, hardened control).
- `evidence/cgnat-live-v0291-bridge-proof.txt` — live separate-service proof
  over a custom Docker bridge subnet explicitly configured as `100.64.0.0/24`.
- `pocs/live_cgnat_listener.py` — listener used in the live run.
- `pocs/live_cgnat_repro.sh` — end-to-end reproduction script.
- `pocs/cgnat_workspace_preview_e2e_test.go` — handler-level test (v0.29.1).
- `hardening/0001-egress-shared-address.patch` — candidate fix.
