# Security Policy

**norxs Technology LLC** operates a security assurance program conformant with
**OpenChain ISO/IEC 18974:2023** and aligned with the **NIST Cybersecurity
Framework (CSF) 2.0**. This document defines how to report vulnerabilities in
this repository and what you can expect from us.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.2.6 and later | Yes |
| before 2.2.6 | No. These versions are withdrawn, see [CHANGELOG.md](CHANGELOG.md) |

## Reporting a Vulnerability

Please do not open a public issue for a vulnerability.

Report privately through one of these channels:

1. **Email:** `security@norxs.com`, use subject prefix `[SECURITY]`
2. **GitHub:** *Security* tab → *Report a vulnerability*

### What to include

- Affected file(s), module(s), and version / commit hash
- Vulnerability class (e.g., CWE identifier if known)
- Reproduction steps or proof-of-concept
- Impact assessment in the context of the target platform
  (NXP S32G, QNX 8.0, Cortex-M7 AUTOSAR R25-11)
- Your preferred credit name for the advisory (optional)

### Our response commitments (Coordinated Vulnerability Disclosure)

| Stage | Target |
|-------|--------|
| Acknowledgement of report | **≤ 2 business days** |
| Initial triage & severity assignment (CVSS v3.1) | ≤ 10 business days |
| Status updates to reporter | At least every 14 days |
| Fix or documented mitigation for confirmed issues | ≤ 90 days (severity-dependent) |
| Coordinated public disclosure | After fix release, agreed with reporter |

We follow ISO/IEC 29147 (vulnerability disclosure) and ISO/IEC 30111
(vulnerability handling) practices. We will not pursue legal action against
good-faith security research conducted within this policy's scope.

## Scope

In scope:
- All production code in `include/` and `src/`
- Build system and CI configuration (`CMakeLists.txt`, `.github/workflows/`)
- Documentation that could lead to insecure deployment if followed

Out of scope:
- Vulnerabilities in third-party dependencies (please report them to the
  project concerned; `NOTICE` and `sbom/` list them)
- Issues requiring physical access to a debug port already considered in the
  threat model (section 8 of `docs/architecture.md`)
- Denial of service against the public GitHub repository itself

## Security Design Context

The measures are described in section 8 of `docs/architecture.md`:

- **UN R155 / ISO/SAE 21434** threat-model-driven controls:
  default-deny access control (`IamSecurityController`), per-source token-bucket
  rate limiting (`RateLimiter`), AES-CMAC verification in
  the NXP HSE (`HseAdapter`)
- **AUTOSAR E2E Profile 5** integrity protection on the cross-core IPC path
- **Fail-secure defaults:** authorization table exhaustion and rate-limiter
  table exhaustion both deny, never allow

The tasks of the integrator are listed in `README.md`, "Status and limitations".

## Known Vulnerabilities Process (ISO/IEC 18974, 4.1.5 and 4.3.2)

- Newly disclosed vulnerabilities in components listed in our SBOM
  (`sbom/norxs-soa-gateway.spdx.json`) are monitored against the
  NVD / GitHub Advisory Database.
- Confirmed vulnerabilities affecting released versions are communicated via
  GitHub Security Advisories on this repository and noted in `CHANGELOG.md`.

## PGP / Encrypted Reports

If you require encrypted communication, request our current PGP key via
`security@norxs.com` before sending sensitive details.

(c) 2026 norxs Technology LLC
