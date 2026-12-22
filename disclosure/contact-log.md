# Disclosure contact log — OBT-SSRF-02

Status: **submitted to VulnCheck** on 2026-12-06T20:31Z. VulnCheck acts as the
CNA and handles contact with the vendor; the reporter has made no direct vendor
contact.

| UTC | Direction | Channel | Reference | Note |
|---|---|---|---|---|
| 2026-12-06T20:31Z | outbound | VulnCheck submission | `3e258073-b466-489e-a8e1-b75df939d105` | Submitted for CNA handling; VulnCheck owns vendor contact. |
| — | — | Vendor (via VulnCheck) | — | Pending VulnCheck |
| 2026-12-22T19:51Z | outbound | GitHub private advisory (obot-platform/obot) | [GHSA-vmff-xvmw-px7c](https://github.com/obot-platform/obot/security/advisories/GHSA-vmff-xvmw-px7c) | Reported directly to maintainers. State: `triage`, severity Medium, unpublished, no CVE ID yet. |
| 2026-12-22T19:54Z | outbound | GitHub advisory comment | [comment 468851](https://github.com/obot-platform/obot/security/advisories/GHSA-vmff-xvmw-px7c#advisory-comment-468851) | Follow-up to maintainers: v0.30.0 live re-test, scope question (RFC 6598 route), prior VulnCheck reference, AI-use statement. |

## Watch items

- Track the submission under reference `3e258073-b466-489e-a8e1-b75df939d105`.
- Package is public: <https://github.com/Teycir/obot-cve> (tag `v2.2`, archive
  hash in `evidence/release-v2.2-zip.sha256.txt`).
- GHSA-r3m3-5rmh-h3fm / PR #8216: if upstream extends that advisory to RFC 6598,
  this becomes an incomplete-fix variant; tell VulnCheck.
- If VulnCheck asks for a live-deployment reproduction, note that the package
  validates production code in-process, not a running instance.
