# AGENTS.md

Entry point for agents working with `Teycir/obot-cve`. Machine-readable facts are in [`advisory.json`](advisory.json); this file says where things are and how to treat them. Facts come from this repository's own files and are current as of 2026-12-07.

## Summary

- **Title:** obot: SSRF egress-guard bypass via RFC 6598 100.64.0.0/10 (OBT-SSRF-02)
- **Product:** obot-platform/obot (@ ab950ea6ee95748c640a97f0e4adeea7f9e9a024, 2026-12-04, Go 1.27.4) (https://github.com/obot-platform/obot)
- **Issue:** RFC 6598 shared address space (100.64.0.0/10, the default Tailscale range and CGNAT space) is not classified as non-public, so it passes the `BlockPrivateIP` guard on remote MCP servers and OAuth discovery.
- **Affected:** obot-platform/obot @ ab950ea6ee95748c640a97f0e4adeea7f9e9a024
- **Fix status:** Not recorded in README
- **CVE:** No CVE ID recorded in this repo's files
- **Disclosure:** Submitted to VulnCheck 2026-12-06 20:31 under reference 3e258073-b466-489e-a8e1-b75df939d105; VulnCheck handles vendor contact
- **Status:** Submitted to VulnCheck 2026-12-06; no CVE ID recorded.

## Findings

| ID | Finding | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| OBT-SSRF-02 | SSRF egress-guard bypass via RFC 6598 100.64.0.0/10 | Medium | 6.8 `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N` | Confirmed end-to-end (Scenario B); submitted to VulnCheck |

- OBT-SSRF-02: README gives 4.1 Medium for the blind-only Scenario A

## Where to look

Read in this order: `advisory.json`, `README.md`.

| Path | Contents |
|---|---|
| `README.md` | Overview: timeline, findings table, reproduce steps |
| `cve-submission/` | Pack submitted to the CNA (advisory, PoC copy, manifest) |
| `disclosure/` | Vendor/CNA contact log and sent messages |
| `evidence/` | Captured transcripts and proof artifacts |
| `hardening/` | Hardening material |
| `pocs/` | Proof-of-concept scripts (authorised lab use only) |
| `submission/` | Submission pack |

## Integrity

Checksum manifests, checked with `sha256sum -c` on 2026-12-07:

- `evidence/SHA256SUMS.txt`: verifies when run from the repository root

## Rules

- `advisory.json` and this repository's files are the source of truth for CVE ID, CVSS and status. A null or empty CVE means none is recorded here. Never infer or invent a CVE ID or score. If another document (for example a profile README or an index) disagrees, report the discrepancy instead of choosing a side.
- Do not edit, rename or regenerate files covered by a checksum manifest, or archived/sent disclosure material (`evidence/`, `disclosure/`, signed manifests).
- PoCs are research artefacts for authorised testing of systems you own or have permission to test. Do not run them against third parties.
- README calls this pack v2.3.
