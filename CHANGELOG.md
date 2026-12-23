# Changelog

All notable changes are listed here. The versions follow
[Semantic Versioning](https://semver.org/).

## [2.2.2] - 2026-12-24

### Fixed

- `DdsQosEnforcer::CheckDeadlines()` reports `kTimeout` when the clock fails. Before, it reported that
  all deadlines are met, although a silent topic could no longer be detected.

### Added

- 53 unit tests. Among them are those for the 18 conditions that did not have MC/DC, for the calls
  before `Init()`, for full tables, and for faults in the tables of the modules.
- `tests/test_clock.cpp`: the tests set the time, also to a clock that runs backwards or fails.
- `tools/check_mcdc.py` and the CI job `mcdc`: MC/DC with Clang 18, open decisions in
  `docs/coverage-record.md`.

### Changed

- The repository is called vehicle-soa-gateway. Its name was autosar-soa-gateway.
- Terms for contributions in `CONTRIBUTING.md`: norxs may also pass contributions on under other
  terms, including those of a commercial license.
- `NOTICE`: trademarks, and the rights of others that the license does not cover.
- The release workflow can also be started by hand; it then creates the tag of the version.

## [2.1.2] - 2026-12-22

- License: compiling and running the software for evaluation is permitted.
- CI: time limit for every job; the installation of packages is repeated when a mirror stalls.

## [2.1.1] - 2026-12-22

- Documents and comments revised, drawing of the structure added. The behaviour is unchanged.

## [2.1.0] - 2026-12-22

### Added

- `SafetyArbitrator::RequestMinimumState()`: a monitor outside the arbitrator can require a
  degraded state. The arbitrator commands the more severe of the request and the state derived
  from the sensor domains, and remains the only sender on the command channel.
- `tests/fuzz_safety_path.cpp`: libFuzzer target from the sensor-health message to the command
  for the Cortex-M7, run in CI for 120 seconds.
- Releases with source archive, bill of materials, checksums and an attestation of origin.
- SPDX license identifier in every source file, checked in CI.

## [2.0.0] - 2026-12-22

The layout of the IPC slot and the interface of `HseAdapter` have changed. Both sides of the IPC
channel have to be updated together.

### Security

- `HseAdapter` follows the messaging unit protocol, identifiers and response codes of the
  published NXP driver. It accepts the success code only and discards late answers.
- `HseAdapter`: data goes through a memory block whose bus address the integrator provides.
- `IamSecurityController`: a request for several actions needs a permission for each of them.
- `IamSecurityController`: the audit log keeps the oldest entries and counts lost ones
  (`LostAuditEntries()`).
- `IpcBridge` keeps its write index in private memory and reports a damaged control block.

### Added

- `ReportIntegrityViolation()` requests the emergency stop, which is latched.
- Tests for `HseAdapter` with a simulated messaging unit; 137 test cases in all.
- `tools/generate_sbom.py` writes and checks the bill of materials, with SHA-256.
- CI: limit of 90 % for the line coverage, AddressSanitizer and UndefinedBehaviorSanitizer, build
  for the Cortex-M7, CodeQL. Actions are pinned to a commit.

### Changed

- The build for the Cortex-M7 contains `IpcBridge` only. The other modules need a POSIX clock.
- Documents revised, limitations listed.

### Fixed

- `IpcBridge`: slots are protected according to PRS_E2EProtocol, Profile 5, and tested against
  the example of the specification.
- `SafetyArbitrator::ComputeRequiredState()`: with several failed sensors the most severe state
  applies. The defect was found by the exhaustive check in
  [sotif-plausibility-gate](https://github.com/norxs-tech/sotif-plausibility-gate).
- `SafetyArbitrator`: an undelivered command is repeated until it is delivered; every overdue
  cycle of a mandatory domain counts as a fault; NaN and unknown health values are rejected.
- `DdsQosEnforcer::CheckDeadlines()` reports every silent topic.

### Removed

- `HseAdapter::VerifyCertificate()`. The HSE verifies signatures and does not validate X.509
  certificates.

## Withdrawn versions

Versions 1.0.0 and 1.0.1 (June 2026) contain defects in safety and security functions and must not
be used.
