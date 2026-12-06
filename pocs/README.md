# PoCs

- `cgnat_bypass_test.go` — drops into `pkg/safehttp/`; shows `ValidateURL` accepts
  `100.64.0.1` and `100.127.255.254` with every egress block enabled.
- `cgnat_check.go` — standalone `net.IP.IsPrivate` classifier check.
- `egress_proof_test.go` — drops into `pkg/mcp/`; binds a listener on `100.64.0.1`
  and drives the production `strictEgressClient` through OAuth discovery and
  dynamic client registration. It records the hit count and a unique body.
- `oauth_debugger_api_test.go` — drops into `pkg/api/handlers/`; drives the real
  `RegisterOAuthDebuggerClient` handler with `DisallowPrivateIPMCP=true`, binds
  the listener on `100.64.0.1`, and asserts the POST arrives and its 500 body is
  returned in the handler error. The error is also asserted not to be
  `*types.ErrHTTP`, so the API's 500 branch applies.
- `server_error_serialization_test.go` — drops into `pkg/api/server/`; feeds that
  error shape through the real `Server.Wrap` and asserts HTTP 500 with the body.

End-to-end run (Linux; the alias is temporary and removed afterwards). Run the
`ip addr` commands as root:

```bash
cd /tmp/obot
git checkout ab950ea6ee95748c640a97f0e4adeea7f9e9a024
cp /path/to/obot-cve/pocs/egress_proof_test.go pkg/mcp/
ip addr add 100.64.0.1/32 dev lo
OBOT_E2E_MODE=vulnerable GOTOOLCHAIN=go1.27.4 \
  go test -count=1 -v ./pkg/mcp -run TestE2EVulnerable
ip addr del 100.64.0.1/32 dev lo
```

Expected (unpatched): both tests report `CONNECTED ... (1 hit(s))` and the internal
body `OBT-SSRF-02-INTERNAL-BODY-9f3c7a` in the returned error.

With the hardening patch applied, use `OBOT_E2E_MODE=hardened` and
`-run TestE2EHardenedSharedAddress`: the call fails with
`resolves to blocked private IP 100.64.0.1` and the listener gets zero hits.

Real handler and API response (same alias, still run as root):

```bash
cp /path/to/obot-cve/pocs/oauth_debugger_api_test.go pkg/api/handlers/
cp /path/to/obot-cve/pocs/server_error_serialization_test.go pkg/api/server/
OBOT_E2E_MODE=vulnerable GOTOOLCHAIN=go1.27.4 \
  go test -count=1 -v ./pkg/api/handlers -run TestE2EOAuthDebuggerSharedAddress
GOTOOLCHAIN=go1.27.4 \
  go test -count=1 -v ./pkg/api/server -run TestServerWrapSerializesDebuggerErrorBody
```

Expected: a `POST 100.64.0.1:<port>/register` with Obot's registration JSON, the
internal body in the handler error, and an HTTP 500 carrying that body. Under
`OBOT_E2E_MODE=hardened`, the handler is refused before connecting (zero hits).
