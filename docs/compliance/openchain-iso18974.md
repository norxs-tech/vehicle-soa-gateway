# Security Assurance: ISO/IEC 18974:2023

ISO/IEC 18974 defines the key requirements of a quality **open source security
assurance program**: how an organisation finds known vulnerabilities in its
software components and responds to them. This document shows how the requirements
are met in this repository.

| ISO/IEC 18974 requirement | Implementation in this repository |
|---|---|
| **4.1.1** Policy | `SECURITY.md` (public disclosure policy) and this mapping |
| **4.1.2** Competence | The person responsible for the program holds the certificate Automotive Cybersecurity Professional (TÜV), ISO/SAE 21434 |
| **4.1.3** Awareness | `CONTRIBUTING.md` holds the rules for secure code (no heap, no exceptions, refuse on failure); CI checks them on every pull request |
| **4.1.4** Program scope | All public repositories of the `norxs-tech` organisation; each repository states its own scope |
| **4.1.5** Standard practice implementation | Dependabot updates and dependency review for the workflow actions, CodeQL every week; triage within 7 days, CVSS v3.1, fix within 90 days, GitHub Security Advisory and `CHANGELOG.md` entry (`SECURITY.md`) |
| **4.2.1** Access | Private reports to `security@norxs.com`, subject `[SECURITY]` (`SECURITY.md`) |
| **4.2.2** Effectively resourced | The times for the answer and the fix are published in `SECURITY.md` |
| **4.3.1** Software bill of materials | SPDX 2.3, `sbom/norxs-soa-gateway.spdx.json`; CI fails when it does not match the source tree |
| **4.3.2** Security assurance | The library has no third-party components at run time. GoogleTest is the only test dependency. Evidence of the checks: `docs/verification-report.md` and the artifacts of each CI run |

## Technical Controls Relevant to Security Assurance

| Control | Module | Reference |
|---|---|---|
| Default-deny access control with audit log | `IamSecurityController` | UN R155, 7.3.7 |
| Per-source token-bucket rate limiting, fail-secure on table exhaustion | `RateLimiter` | UN R155, Annex 5 |
| AES-CMAC and random numbers via the HSE, failing closed | `HseAdapter` | ISO/SAE 21434 |
| E2E Profile 5 on cross-core IPC | `IpcBridge` | AUTOSAR PRS_E2EProtocol |
| No dynamic allocation / no exceptions / lock-free atomics only | all production code | AUTOSAR C++14 |

## Limitations

1. `HseAdapter` is tested against a simulated messaging unit. The cryptographic
   operation itself has not been exercised on silicon.
2. Fuzz testing covers the safety path (`tests/fuzz_safety_path.cpp`). Service
   registry, access control and rate limiter have unit tests only.

(c) 2026 norxs Technology LLC
