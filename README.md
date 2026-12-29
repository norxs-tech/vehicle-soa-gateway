# SOA Gateway

Gateway between a perception computer and the safety controller of a vehicle: SOME/IP and DDS,
access control, sensor health arbitration and an E2E-protected channel.
A reference implementation by [norxs Technology LLC](https://www.norxs.com/).

[![CI](https://github.com/norxs-tech/vehicle-soa-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/norxs-tech/vehicle-soa-gateway/actions/workflows/ci.yml)
[![CodeQL](https://github.com/norxs-tech/vehicle-soa-gateway/actions/workflows/codeql.yml/badge.svg)](https://github.com/norxs-tech/vehicle-soa-gateway/actions/workflows/codeql.yml)

| | |
|---|---|
| **Version** | 2.2.6 · [Releases](https://github.com/norxs-tech/vehicle-soa-gateway/releases) · [Changes](CHANGELOG.md) |
| **Language** | C++14, AUTOSAR C++14 guidelines |
| **Target** | NXP S32G: Cortex-A53 with QNX or Linux; `IpcBridge` also on the Cortex-M7 |
| **Designed for** | ISO 26262 (ASIL D), ISO/SAE 21434, UN R155 |
| **Compliance** | [ISO/IEC 5230](docs/compliance/openchain-iso5230.md) · [ISO/IEC 18974](docs/compliance/openchain-iso18974.md) · [NIST CSF 2.0](docs/compliance/nist-csf.md) |
| **Part of** | [Zonal E/E reference stack](https://www.norxs.com/capability/zonal#vehicle-soa-gateway), www.norxs.com |
| **Bill of materials** | [SPDX 2.3](sbom/norxs-soa-gateway.spdx.json) |
| **License** | [norxs Reference Implementation License v1.0](LICENSE) |

## Overview

The gateway runs on the Cortex-A53 cluster of an NXP S32G, between a perception and planning
computer and the safety supervisor on the Cortex-M7. It contains the building blocks for that
position: service registry and event dispatch, rate limiting, message authentication, access
control, arbitration of the sensor health and an E2E-protected channel to the Cortex-M7.

The tasks of the integrator are listed under [Status and limitations](#status-and-limitations).

![Structure of the SOA gateway: receive path, safety arbitrator and IPC bridge](docs/img/structure.svg)

## Verification

| Check | Result |
|-------|--------|
| Tests (GoogleTest, ASan and UBSan) | **232 of 232 passed** |
| Receive path, from a SOME/IP frame to the command for the Cortex-M7 | 8 of these tests, with changed, repeated, unauthorized and flooding frames |
| Modules on several threads | 12 of these tests; ThreadSanitizer finds no data race |
| Line / function / branch coverage | **99.9 % / 100 % / 99.5 %** (gcovr) |
| MC/DC | **51 of 51** conditions in decisions with several conditions; of the decisions with one condition, 214 of 217 have been true and false. The [coverage record](docs/coverage-record.md) gives the reason for the others |
| Conditions replaced by true and by false, one at a time | **517 of 526** errors found, the others have no effect |
| E2E Profile 5 | CRC check value 0x29B1 and the example vector of PRS_E2EProtocol |
| cppcheck (`--enable=all`) | 0 findings |
| CodeQL (`security-and-quality`) | no open finding, checked with every push |
| GCC `-Wall -Wextra -Wpedantic -Wshadow -Wconversion` | 0 warnings |
| Pattern scan: `throw`, `std::mutex`, heap allocation, dynamic containers | 0 occurrences |

Method and full results: [verification report](docs/verification-report.md).

### Platforms

The following platforms (OS/CPU combinations) are tested in CI with every change. The tests of a
release run on its source archive, on x86_64 and aarch64.

| OS | CPU | Compiler |
|---|---|---|
| Linux | x86_64 | Clang 18 with ASan and UBSan; Clang 18 with ThreadSanitizer; GCC 13, optimized |
| Linux | aarch64 | Clang 18 with ThreadSanitizer; GCC 13, optimized for the Cortex-A53 |

## Degradation matrix

| Fault condition | State | Speed cap |
|---|---|---|
| All nominal | `kFullOperation` | 130 km/h |
| LiDAR failed | `kRadarCameraFallback` | 100 km/h |
| Radar failed | `kLidarCameraFallback` | 100 km/h |
| Camera failed | `kLidarRadarFallback` | 30 km/h |
| GNSS failed | `kDeadReckoningMode` | 30 km/h |
| IMU failed | `kReducedDynamics` | 30 km/h |
| LiDAR and radar failed | `kMinimalRiskCondition` | 20 km/h, pull over within 10 s |
| Mandatory domain faulty for 3 reports or overdue cycles | `kMinimalRiskCondition` | 20 km/h, pull over within 10 s |
| Integrity violation reported (`ReportIntegrityViolation()`) or no time base | `kEmergencyStop` | 0 km/h, latched until restart |
| Request of an external monitor (`RequestMinimumState()`) | at least the requested state | as in the row of the state |

With several faults the most severe matching state applies. A sensor domain counts as
failed 100 ms after its last heartbeat. A command that cannot be written to the ring
buffer stays pending and is sent again in every cycle.

## Modules

| Module | Purpose | Reference |
|---|---|---|
| `SoaServiceManager` | Service discovery and lock-free dispatch of events | AUTOSAR SOME/IP |
| `NetworkAdapter` | Interface for a SOME/IP or DDS stack | AUTOSAR SOME/IP, OMG DDS |
| `RateLimiter` | Token bucket per source; a full table refuses new sources | UN R155, Annex 5 |
| `HseAdapter` | Client of the NXP HSE: AES-CMAC, random numbers | NXP HSE firmware interface |
| `IamSecurityController` | Access control per principal, service and method, default deny; audit log that keeps its oldest entries | UN R155, 7.3.7 |
| `SafetyArbitrator` | Eight operating states, latched emergency stop, repeated delivery of commands | ISO 26262-4, ISO 26262-6 |
| `IpcBridge` | Ring buffer in shared memory with E2E Profile 5 | AUTOSAR PRS_E2EProtocol |
| `DdsQosEnforcer` | Topic, length and deadline of DDS samples | OMG DDS 1.4 |
| `DeadSubscriberMonitor` | Heartbeat of the subscribers | |

All symbols are in the namespace `norxs::soa`.

## Status and limitations

- The integration supplies the receive task that chains rate limiter, message authentication,
  access control and event dispatch, and a concrete `NetworkAdapter` for SOME/IP or DDS.
  `tests/test_receive_chain.cpp` shows both for SOME/IP, from a frame on the network to the
  command in the ring buffer.
- The tests of `HseAdapter` use a model of the messaging unit. The integrator takes two
  identifiers from the HSE firmware package of NXP (`HseFirmwareIds`), and places the
  descriptor memory where it is non-cacheable and visible to the HSE.
- Messages are authenticated with symmetric keys in the HSE. A system with X.509 certificates
  parses and validates the chains in a component of its own.
- The access control decides per principal, service and method. Roles are stored with a policy
  for the audit.
- `DdsQosEnforcer` monitors topic, length and deadline. The DDS middleware applies reliability,
  latency budget and history. If the clock fails, `CheckDeadlines()` reports a timeout without a
  topic; the integrator treats every topic as late.
- Safe-state commands are sent when the state changes. The supervisor on the Cortex-M7 monitors
  the gateway itself, for example with a cyclic alive message.
- A recovery takes effect in the cycle in which the faults are gone. The integrator adds a hold
  time where the vehicle function needs one.
- The slot layout of `IpcBridge` is that of this repository. The
  [safety-supervisor](https://github.com/norxs-tech/safety-supervisor) uses its own frame
  layout; the integrator selects one layout for both sides.
- The vehicle programme adds the qualification of the tools (ISO 26262-8, clause 11), the safety
  case and the certification.

## Build and test

Requirements: CMake 3.16 or later, a C++14 compiler (CI uses GCC 13 and Clang 18) and GoogleTest
for the tests.

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

| Option or tool chain | Purpose |
|---|---|
| `BUILD_TESTS` | Unit tests |
| `ENABLE_COVERAGE` | Instrumentation for gcov |
| `BUILD_FUZZING` | `fuzz_safety_path`, Clang only |
| `cmake/Toolchain-QNX.cmake` | Cortex-A53 with QNX SDP 8.0 |
| `cmake/Toolchain-S32G-M7.cmake` | Cortex-M7, `IpcBridge` only: the receiving side of the channel |

## Documentation

| Document | Content |
|---|---|
| [Architecture](docs/architecture.md) | Data flow, concurrency, E2E protocol, memory layout |
| [Verification report](docs/verification-report.md) | Tests, coverage, fuzzing, static analysis |
| [Coverage record](docs/coverage-record.md) | MC/DC, open decisions and their reasons |
| [ISO/IEC 5230](docs/compliance/openchain-iso5230.md) | License compliance |
| [ISO/IEC 18974](docs/compliance/openchain-iso18974.md) | Security assurance |
| [NIST CSF 2.0](docs/compliance/nist-csf.md) | Mapping to the framework |
| [Changelog](CHANGELOG.md) | Content of the version |

## Releases

Every release is built by GitHub Actions from a tagged commit whose checks have passed. It
contains the source archive, the bill of materials, the results of the tests, SHA-256 checksums,
and signed attestations of the origin and of the tests. To check a download:

```bash
sha256sum --check SHA256SUMS
gh attestation verify vehicle-soa-gateway-2.2.6.tar.gz --repo norxs-tech/vehicle-soa-gateway
gh attestation verify vehicle-soa-gateway-2.2.6.tar.gz --repo norxs-tech/vehicle-soa-gateway \
  --predicate-type https://in-toto.io/attestation/test-result/v0.1
```

The releases meet [SLSA Build Level 2](https://slsa.dev/spec/v1.2/build-track-basics#build-l2-hosted-build-platform)
through [GitHub artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations).

## Support and security

| Subject | Contact |
|---|---|
| Question, defect, proposal | [Issues](https://github.com/norxs-tech/vehicle-soa-gateway/issues) |
| Vulnerability | security@norxs.com, in private. See [SECURITY.md](SECURITY.md) |
| License, integration, work products | contact@norxs.com |

[CONTRIBUTING.md](CONTRIBUTING.md) describes the rules for changes.

## License

[norxs Reference Implementation License v1.0](LICENSE). The source can be read, compiled and
run for evaluation; use in a product requires a [commercial license](https://www.norxs.com/licensing).

norxs supplies the license together with the work that a vehicle programme needs:
ISO 26262 analyses (FMEA, FTA, DFA), ISO/SAE 21434 and UN R155 work products, ASPICE process
documentation, integration and maintenance.

(c) 2026 norxs Technology LLC
