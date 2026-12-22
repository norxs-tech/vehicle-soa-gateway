# SOA Gateway

Gateway between a perception computer and the safety controller of a vehicle: SOME/IP and DDS,
access control, sensor health arbitration and an E2E-protected channel.
A reference implementation by [norxs Technology LLC](https://www.norxs.com/).

[![CI](https://github.com/norxs-tech/autosar-soa-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/norxs-tech/autosar-soa-gateway/actions/workflows/ci.yml)
[![CodeQL](https://github.com/norxs-tech/autosar-soa-gateway/actions/workflows/codeql.yml/badge.svg)](https://github.com/norxs-tech/autosar-soa-gateway/actions/workflows/codeql.yml)

| | |
|---|---|
| **Version** | 2.1.0 · [Releases](https://github.com/norxs-tech/autosar-soa-gateway/releases) · [Changes](CHANGELOG.md) |
| **Language** | C++14, AUTOSAR C++14 guidelines |
| **Target** | NXP S32G: Cortex-A53 with QNX or Linux; `IpcBridge` also on the Cortex-M7 |
| **Designed for** | ISO 26262 (ASIL D), ISO/SAE 21434, UN R155 |
| **Compliance** | [ISO/IEC 5230](docs/compliance/openchain-iso5230.md) · [ISO/IEC 18974](docs/compliance/openchain-iso18974.md) · [NIST CSF 2.0](docs/compliance/nist-csf.md) |
| **Bill of materials** | [SPDX 2.3](sbom/norxs-soa-gateway.spdx.json) |
| **License** | [norxs Reference Implementation License v1.0](LICENSE) |

---

## What This Is

A C++14 reference implementation of a **service-oriented architecture (SOA) gateway**
for the Cortex-A53 cluster of the NXP S32G. It sits between a perception and planning
computer and the safety supervisor on the Cortex-M7, and contains the building blocks for
that position: service registry and event dispatch, rate limiting, access control, message
authentication, sensor health arbitration and an E2E-protected channel to the Cortex-M7.

It shows how we build this kind of software. It is not a production release; what an
integrator has to add is listed under [Status and Limitations](#status-and-limitations).

---

## System Architecture

```
┌─────────────────────────────────────────────────────┐
│        AI Domain  (e.g., NVIDIA Orin)               │
│        ADAS Perception · Planning · ROS2/DDS        │
└────────────────────────┬────────────────────────────┘
                         │  Automotive Ethernet (1000BASE-T1)
                         │  SOME/IP over UDP  |  DDS over RTPS
                         ▼
┌─────────────────────────────────────────────────────┐
│   NXP S32G SoC — Cortex-A53 Cluster (QNX 8.0)      │
│                                                     │
│   ┌───────────────┐     ┌───────────────────────┐   │
│   │NetworkAdapter │────▶│  RateLimiter          │   │
│   │(SOME/IP·DDS)  │     │  (Token Bucket,       │   │
│   └───────────────┘     │   20 burst, 5tok/ms)  │   │
│                         └──────────┬────────────┘   │
│   ┌───────────────┐                │                │
│   │  HseAdapter   │     ┌──────────▼────────────┐   │
│   │  (AES-CMAC    │────▶│IamSecurityController  │   │
│   │   and random) │     │(default deny, audit)  │   │
│   └───────────────┘     └──────────┬────────────┘   │
│                                    │ authorised      │
│   ┌───────────────┐     ┌──────────▼────────────┐   │
│   │DdsQosEnforcer │     │  SoaServiceManager    │   │
│   │(topic, length,│────▶│  (SD lifecycle,       │   │
│   │ deadline)     │     │   SPSC Pub/Sub,       │   │
│   │               │     │   lock-free dispatch) │   │
│   └───────────────┘     └──────────┬────────────┘   │
│                                    │ SoaEvent        │
│   ┌───────────────┐     ┌──────────▼────────────┐   │
│   │DeadSubscriber │     │  SafetyArbitrator     │   │
│   │Monitor        │     │  (state machine,      │   │
│   │(heartbeat TTL,│     │   degradation matrix, │   │
│   │ 2000ms evict) │     │   emergency stop)     │   │
│   └───────────────┘     └──────────┬────────────┘   │
│                                    │ SafeStateCmd    │
│                         ┌──────────▼────────────┐   │
│                         │     IpcBridge         │   │
│                         │  (SPSC ring, E2E P5,  │   │
│                         │   seq_cst barriers)   │   │
│                         └──────────┬────────────┘   │
└────────────────────────────────────┼────────────────┘
                                     │
              Shared SRAM  ──────────┘  (Cache-Inhibited, MPU-protected)
              IpcRingBuffer: 32 slots × 148 bytes
              E2E Profile 5: CRC-16, 8-bit counter, Data ID
                                     │
┌────────────────────────────────────▼────────────────┐
│   NXP S32G SoC — Cortex-M7 Cluster (AUTOSAR R25-11) │
│   Safety Supervisor                                 │
│   WdgM · ComM · Dem · FiM                           │
└─────────────────────────────────────────────────────┘
```

---

## Module Inventory

| Module | File(s) | Purpose | Standard |
|--------|---------|---------|----------|
| **SoaServiceManager** | `SoaServiceManager.hpp/cpp` | SOME/IP SD lifecycle, lock-free SPSC Pub/Sub event dispatch | AUTOSAR AP SOME/IP |
| **NetworkAdapter** | `NetworkAdapter.hpp` | Pure abstract interface for SOME/IP & DDS protocol adapters | SOME/IP TR |
| **IamSecurityController** | `IamSecurityController.hpp/cpp` | Access control per principal, service and method, default deny; audit log that keeps the oldest entries and counts lost ones | UN R155, 7.3.7 |
| **IpcBridge** | `IpcBridge.hpp/cpp` | Cross-core SPSC ring buffer with AUTOSAR E2E Profile 5 | AUTOSAR PRS_E2EProtocol |
| **HseAdapter** | `HseAdapter.hpp/cpp` | Client for the NXP HSE: AES-CMAC generation and verification, random numbers | NXP HSE firmware interface |
| **RateLimiter** | `RateLimiter.hpp/cpp` | Token bucket per source; a full table denies new sources | UN R155, Annex 5 |
| **DdsQosPolicy** | `DdsQosPolicy.hpp/cpp` | QoS profiles per topic; topic and length check, deadline monitoring | OMG DDS 1.4 |
| **DeadSubscriberMonitor** | `DeadSubscriberMonitor.hpp/cpp` | Heartbeat timeout 2000 ms, `ScanAndEvict()`, callback on loss | AUTOSAR AP |
| **SafetyArbitrator** | `SafetyArbitrator.hpp/cpp` | Degradation matrix with 8 states, latched emergency stop, repeated delivery of commands, range checks | ISO 26262-4, ISO 26262-6 |

---

## Safety Degradation Matrix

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

---

## Verification

| Check | Result (host build) |
|-------|--------|
| Unit tests (GoogleTest, ASan and UBSan) | **142 of 142 passed** |
| Line / function / branch coverage | **93.1 % / 98.3 % / 82.5 %** (gcovr) |
| E2E Profile 5 | CRC check value 0x29B1 and the example vector of PRS_E2EProtocol |
| cppcheck (`--enable=all`) | 0 findings |
| GCC `-Wall -Wextra -Wpedantic -Wshadow -Wconversion` | 0 warnings |
| Pattern scan: `throw`, `std::mutex`, heap allocation, dynamic containers | 0 occurrences |

Details: [docs/verification-report.md](docs/verification-report.md)

---

## Status and Limitations

- The modules are provided and tested one by one. The receive task that chains rate
  limiter, message authentication, access control and event dispatch is part of the
  integration, and so is a concrete `NetworkAdapter` for SOME/IP or DDS.
- `HseAdapter` is tested against a simulated messaging unit, not against silicon. Two
  identifiers have to be taken from the HSE firmware package of NXP (`HseFirmwareIds`).
  The descriptor memory must be non-cacheable and visible to the HSE.
- Certificate handling is not included: the HSE verifies signatures, it does not parse or
  validate X.509 chains.
- The access control works per principal. Roles can be registered and are stored with a
  policy, they do not take part in the decision.
- `DdsQosEnforcer` monitors the deadline. Reliability, latency budget and history are
  stored for the DDS middleware, which has to apply them.
- Safe-state commands are sent when the state changes. The supervisor on the Cortex-M7
  needs its own supervision of the gateway, for example a cyclic alive message.
- A recovery takes effect in the cycle in which the faults are gone. A hold time has to be
  added where the vehicle function needs one.
- The slot layout of `IpcBridge` is that of this repository. The
  [safety-supervisor](https://github.com/norxs-tech/safety-supervisor) uses its own frame
  layout; the integrator selects one layout for both sides.
- Structural coverage is measured as line, function and branch coverage. MC/DC has not
  been measured. There is no safety case and no certification for this code.

---

## Build Instructions

### Requirements
- CMake ≥ 3.16
- GCC ≥ 11 or Clang ≥ 14 (host build)
- QNX SDP 8.0 (target build, see `cmake/Toolchain-QNX.cmake`)
- GoogleTest (for tests)
- lcov + genhtml (for coverage reports)
- cppcheck (for static analysis)

### Library only
```bash
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
```

### With unit tests (GCC)
```bash
cmake .. -DBUILD_TESTS=ON -DCMAKE_BUILD_TYPE=Debug
make -j$(nproc)
./soa_gateway_tests --gtest_output=xml:test_core.xml
./safety_arbitrator_tests --gtest_output=xml:test_arbitrator.xml
```

### With coverage report
```bash
cmake .. -DBUILD_TESTS=ON -DENABLE_COVERAGE=ON
make -j$(nproc)
./soa_gateway_tests && ./safety_arbitrator_tests
make coverage
# Open: build/coverage_html/index.html
```

### Fuzzing (Clang)
```bash
CXX=clang++ cmake -B build-fuzz -DBUILD_FUZZING=ON && cmake --build build-fuzz
mkdir -p corpus && ./build-fuzz/fuzz_safety_path -max_total_time=120 -max_len=1024 corpus
```

### Static analysis
```bash
make analyze
# Report: build/cppcheck_report.xml  (zero errors required)
```

### QNX cross-compilation (NXP S32G target)
```bash
source /path/to/qnx800/qnxsdp-env.sh
cmake .. \
  -DCMAKE_TOOLCHAIN_FILE=cmake/Toolchain-QNX.cmake \
  -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
```

### Cortex-M7 (receiving side of the IPC channel)

The gateway needs a POSIX clock and runs on the Cortex-A53. For the Cortex-M7 the build
contains `IpcBridge` only, whose `VerifyE2e()` checks the received slots.

```bash
cmake .. \
  -DCMAKE_TOOLCHAIN_FILE=cmake/Toolchain-S32G-M7.cmake \
  -DGCC_ARM_PATH=/path/to/arm-gnu-toolchain \
  -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
```

---

## Repository Structure

```
autosar-soa-gateway/
├── include/                    Production header files
│   ├── SoaServiceManager.hpp   Core: SD lifecycle, SPSC dispatch
│   ├── NetworkAdapter.hpp      Abstract: SOME/IP & DDS interface
│   ├── IamSecurityController.hpp  Security: access control + audit log
│   ├── IpcBridge.hpp           IPC: shared SRAM + E2E Profile 5
│   ├── HseAdapter.hpp          Security: NXP HSE client
│   ├── RateLimiter.hpp         Security: token bucket per source
│   ├── DdsQosPolicy.hpp        Middleware: DDS QoS profiles, deadlines
│   ├── DeadSubscriberMonitor.hpp  Middleware: heartbeat TTL
│   └── SafetyArbitrator.hpp    Safety: degradation state machine
├── src/                        Production source files (8 modules)
├── tests/
│   ├── test_soa_gateway.cpp    Core module tests (68 cases)
│   ├── test_hse_adapter.cpp    HSE client against a simulated HSE (10 cases)
│   ├── test_safety_arbitrator.cpp  State machine and commands (64 cases)
│   └── fuzz_safety_path.cpp    Fuzzing: from the message to the command
├── cmake/
│   ├── Toolchain-QNX.cmake     QNX SDP 8.0 cross-compilation
│   └── Toolchain-S32G-M7.cmake Cortex-M7, IpcBridge only
├── docs/
│   ├── architecture.md         Full architecture deep dive
│   ├── verification-report.md  Test · coverage · static-analysis evidence
│   └── compliance/
│       ├── openchain-iso5230.md   OpenChain ISO/IEC 5230 mapping
│       ├── openchain-iso18974.md  OpenChain ISO/IEC 18974 mapping
│       └── nist-csf.md            NIST CSF 2.0 mapping
├── sbom/
│   └── norxs-soa-gateway.spdx.json   SPDX 2.3 SBOM (per-file SHA-1 and SHA-256)
├── tools/generate_sbom.py      Writes and checks the SBOM
├── .github/
│   ├── workflows/ci.yml        Build · Test · Analyze · Compliance · Supply-Chain CI
│   ├── workflows/codeql.yml    CodeQL security analysis
│   ├── workflows/release.yml   Release with bill of materials and attestation
│   └── PULL_REQUEST_TEMPLATE.md
├── CMakeLists.txt
├── LICENSE                     norxs Reference Implementation License v1.0
├── NOTICE                      Third-party attributions (ISO 5230)
├── SECURITY.md                 Vulnerability disclosure policy (ISO 18974)
├── CHANGELOG.md                Full version history
├── CONTRIBUTING.md             Coding standards & contribution guide
└── README.md                   This file
```

---

## Documentation

- **[Architecture Deep Dive](docs/architecture.md)** — System context, data flow,
  concurrency model, E2E protocol, memory layout, standards
- **[Verification Report](docs/verification-report.md)** — Test results,
  coverage, static analysis
- **[CHANGELOG](CHANGELOG.md)** — Complete version history
- **[CONTRIBUTING](CONTRIBUTING.md)** — Coding standards, AUTOSAR compliance
  checklist, PR process
- **[LICENSE](LICENSE)** — norxs Reference Implementation License v1.0

---

## Security and Compliance

| Program | Artifact |
|---------|----------|
| **OpenChain ISO/IEC 5230:2020** (OSS license compliance) | [`docs/compliance/openchain-iso5230.md`](docs/compliance/openchain-iso5230.md) · [`NOTICE`](NOTICE) · [SPDX SBOM](sbom/norxs-soa-gateway.spdx.json) |
| **OpenChain ISO/IEC 18974:2023** (security assurance) | [`docs/compliance/openchain-iso18974.md`](docs/compliance/openchain-iso18974.md) · [`SECURITY.md`](SECURITY.md) |
| **NIST CSF 2.0** | [`docs/compliance/nist-csf.md`](docs/compliance/nist-csf.md) |

- **SBOM:** SPDX 2.3 with SHA-1 and SHA-256 per file, written by
  `tools/generate_sbom.py`; CI fails when it does not match the source tree.
- **Vulnerability disclosure:** private reports to `security@norxs.com`
  (`[SECURITY]`); [`SECURITY.md`](SECURITY.md) states the times for the answer and
  the fix.
- The library has no third-party runtime dependency.

---

## Support

| Subject | Way |
|---------|-----|
| Question, defect, proposal | [Issues](https://github.com/norxs-tech/autosar-soa-gateway/issues) |
| Vulnerability | In private to security@norxs.com, see [SECURITY.md](SECURITY.md) |
| License, integration, work products | contact@norxs.com |

[CONTRIBUTING.md](CONTRIBUTING.md) describes the rules for changes.

---

## License and Commercial Use

This reference implementation is published under the
[norxs Reference Implementation License v1.0](LICENSE). Commercial use requires a separate license
agreement, see [licensing](https://www.norxs.com/licensing).

norxs Technology LLC offers:

- Source rights for use in products
- ISO 26262 safety work products (FMEA, FTA, DFA)
- UN R155 / ISO/SAE 21434 cybersecurity work products
- ASPICE process documentation
- Long-term engineering support and maintenance

**Contact:** [www.norxs.com](https://www.norxs.com/) · contact@norxs.com

---

## Namespace

All symbols reside in `norxs::soa`.

## Standards

ISO 26262 · ISO/SAE 21434 · UN R155 · UN R156 · ASPICE · AUTOSAR C++14 · POSIX

---

*(c) 2026 norxs Technology LLC. All rights reserved.*
