# PoCs

- `cgnat_bypass_test.go` — drops into `pkg/safehttp/`; shows `ValidateURL` accepts
  `100.64.0.1` and `100.127.255.254` with every egress block enabled.
- `cgnat_check.go` — standalone `net.IP.IsPrivate` classifier check.
- `egress_proof_test.go` — drops into `pkg/mcp/`; binds a listener on `100.64.0.1`
  and drives the production `strictEgressClient` through OAuth discovery and
  dynamic client registration. It records the hit count and a unique body.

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
