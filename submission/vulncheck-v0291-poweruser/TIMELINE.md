# OBT-SSRF-02 — timeline after VulnCheck triage

Reference: `3e258073-b466-489e-a8e1-b75df939d105`.

| UTC | Event | Status / evidence |
|---|---|---|
| 2026-12-06 | Static audit of `pkg/safehttp`, `pkg/mcp/manager.go`, `pkg/mcp/oauth.go` at `ab950ea6` | `evidence/source_snippets.txt` |
| 2026-12-06 | Runtime PoC: `ValidateURL` allows `100.64.0.1` / `100.127.255.254` with all egress blocks enabled | `evidence/poc-output.txt`, `pocs/cgnat_bypass_test.go` |
| 2026-12-06 | End-to-end: production `strictEgressClient` connects to a listener on `100.64.0.1`; discovery and DCR bodies reflected | `evidence/e2e-vulnerable.txt`, `pocs/egress_proof_test.go` |
| 2026-12-06 | Version matrix: `pkg/safehttp` chokepoint absent through v0.25.0 (older egress code not tested); vulnerable v0.26.0, v0.26.3, v0.27.0 and `ab950ea6` | `evidence/version-matrix.txt` |
| 2026-12-06 | Duplicate-scope check against obot advisories/issues | duplicate analysis |
| 2026-12-06 | Hardening patch v2 verified; same e2e calls refused before connecting | `evidence/hardening-test-output.txt`, `evidence/e2e-hardened.txt` |
| 2026-12-06 | API-handler proof: the real `RegisterOAuthDebuggerClient` makes the POST under `DisallowPrivateIPMCP=true`, and `Server.Wrap` writes the internal body as HTTP 500 | `evidence/api-handler-e2e.txt`, `pocs/oauth_debugger_api_test.go`, `pocs/server_error_serialization_test.go` |
| 2026-12-06T20:31Z | Original OBT-SSRF-02 submission sent to VulnCheck | Submitted; VulnCheck handles vendor contact. `disclosure/contact-log.md` |
| After 2026-12-06 (exact timestamp not recorded) | VulnCheck triage response raised objections: (1) only Admin/Owner could reach the path; (2) prior demo was unit tests on v0.27.0, not live v0.29.1; (3) RFC 6598 route treated as non-default hardening | Answered by this supplement |
| 2026-12-20T17:49Z | Live v0.29.1 Power User proof captured: Power User (role 128) creates remote MCP entry at `100.64.0.1`, triggers `generate-tool-previews/oauth-url?dryRun=true`, receives listener HTTP 500 body verbatim in HTTP 400 response | `evidence/cgnat-live-v0291-http-proof.txt` |
| 2026-12-20T17:50Z | Hardened control captured: `hardening/0001-egress-shared-address.patch` rejects `100.64.0.1` at entry creation; listener receives 0 bytes | `evidence/cgnat-live-v0291-http-proof.txt` |
| 2026-12-20T17:55Z | Separate-service proof captured: listener in separate container at `100.64.0.2:18999` on a custom Docker bridge subnet explicitly configured as `100.64.0.0/24`; same Power User response-body leak | `evidence/cgnat-live-v0291-bridge-proof.txt` |
| 2026-12-20 | Resubmission package revised: Power User path made primary, Admin/Owner OAuth debugger path secondary; 6.8 score kept provisional; explicit VulnCheck scope question on RFC 6598 route added | `submission/vulncheck-v0291-poweruser/README.md` |
| 2026-12-22 | Latest release v0.30.0 live re-test: same Power User response-body leak (`OBT-SSRF-02-LIVE-INTERNAL-BODY-9d4e7c2a`); 127.0.0.1 and 10.0.0.1 rejected; still vulnerable | `evidence/cgnat-live-v0300-http-proof.txt` |
| 2026-12-22 | Reported to Obot via GitHub private advisory: GHSA-vmff-xvmw-px7c, state `triage`, severity Medium, unpublished, no CVE ID | https://github.com/obot-platform/obot/security/advisories/GHSA-vmff-xvmw-px7c |
| 2026-12-22T19:54Z | Follow-up comment to maintainers: v0.30.0 latest-release re-test, evidence links, scope question on RFC 6598 route, prior VulnCheck reference, AI-use statement | https://github.com/obot-platform/obot/security/advisories/GHSA-vmff-xvmw-px7c#advisory-comment-468851 |
| — | Resubmission sent to VulnCheck | Pending |

## What the supplement answers

- **Admin/Owner-only objection:** answered. Power User (role 128, `power-user` group) creates the entry and triggers the preview; same user gets `403 forbidden` on Admin-only `GET /api/mcp-tunnels`.
- **v0.29.1 live objection:** answered. Clean build of tag `v0.29.1` (`2b72c13808df37b5a2e096b35399aba2c1882839`) with real HTTP server and local auth.
- **Response-body objection:** answered. Listener's unique HTTP 500 body `OBT-SSRF-02-LIVE-INTERNAL-BODY-9d4e7c2a` appears verbatim in the Power User's HTTP 400 response.
- **Non-default network objection:** narrowed, not eliminated. Proof requires a route into RFC 6598; custom Docker bridge is not a default network. Explicit question sent to VulnCheck: whether a Power User response-returning SSRF is out of scope when the only deployment-specific prerequisite is an RFC 6598 route.
