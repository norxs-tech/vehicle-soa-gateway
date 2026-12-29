# SOA Gateway: Architecture

**Version:** 2.2.6, 2026-12-29 \
**Scope:** design of the modules in `include/` and `src/`, and the interfaces that an integrator completes

## Contents

1. [System Context](#1-system-context)
2. [Hardware Platform](#2-hardware-platform)
3. [Module Architecture](#3-module-architecture)
4. [Data Flow Pipeline](#4-data-flow-pipeline)
5. [Concurrency Model](#5-concurrency-model)
6. [AUTOSAR E2E Profile 5](#6-autosar-e2e-profile-5)
7. [Safety Degradation Matrix](#7-safety-degradation-matrix)
8. [Cybersecurity Architecture](#8-cybersecurity-architecture)
9. [Memory Layout](#9-memory-layout)
10. [Standards](#10-standards)

## 1. System Context

![Structure of the gateway between Ethernet, application cores and safety core](img/structure.svg)

The gateway runs on the Cortex-A53 cluster under QNX 8.0 or another POSIX system. A perception
computer reaches it over automotive Ethernet with SOME/IP or DDS. The gateway inspects and authorizes
the messages, evaluates the health of the sensors, and passes commands to the Cortex-M7 through a
ring buffer in shared memory: 32 slots of 148 bytes, protected with AUTOSAR E2E Profile 5.

The software of the Cortex-M7 is in a repository of its own,
[safety-supervisor](https://github.com/norxs-tech/safety-supervisor).

## 2. Hardware Platform

The gateway runs on the Cortex-A53 cluster of the NXP S32G (S32G274A: four Cortex-A53,
three Cortex-M7, 8 MB of system RAM). It needs a POSIX environment with
`clock_gettime(CLOCK_MONOTONIC)`.

Memory shared with other bus masters has to be set up by the integrator:

| Region | Attributes | Access |
|--------|-----------|-------|
| IPC ring buffer (`IpcRingBuffer`, 4752 bytes) | Non-cacheable | Written by the A53. The M7 writes `tail` only. All other masters locked out by the XRDC. |
| HSE exchange memory (`HseSharedMemory`) | Non-cacheable, below 4 GiB on the bus | A53 and HSE |

## 3. Module Architecture

### 3.1 SoaServiceManager

Implements the SOME/IP Service Discovery (SD) lifecycle and a lock-free
Single-Producer/Single-Consumer (SPSC) event dispatch pipeline.

```
kDown ──RequestService()──→ kRequested ──OfferService()──→ kAvailable
  │                             │                              ↑  │
  │                             └──StopService()──→ kDown      │  └──StopService()──→ kStopping
  └───────────────OfferService()───────────────────────────────┘       (send StopOffer)
                                                                        StopService() → kDown
```

**Key design decisions:**
- Plain function pointers (`EventHandler`) instead of `std::function` to
  eliminate heap allocation from the subscriber table.
- SPSC ring buffer (64 slots) with `std::atomic<uint8_t>` head/tail. One thread
  publishes (network receive thread), one thread dispatches (main safety loop).
- `ProcessEvents()` handles the events that are in the queue when it starts, at most 63.
  A flood of events cannot keep the main safety loop from reaching `Arbitrate()`.
- A place in the subscriber table belongs to one thread at a time. `Subscribe()` fills a
  free place, `Unsubscribe()` marks it as removed, and `ProcessEvents()` frees it at the
  start of its next call, when no handler is running. Subscribers can therefore come and
  go while events are dispatched.

### 3.2 NetworkAdapter

Pure abstract interface (`= 0` on all virtual methods) enforcing the
contract that concrete implementations (SOME/IP over UDP, DDS over RTPS)
must satisfy. Key obligations:
- `Receive()` must not block indefinitely, use `SO_RCVTIMEO` or `poll()`.
- `Deserialise()` must validate the SOME/IP protocol version, length field bounds,
  and client ID before constructing a `SoaEvent`.
- `Transmit()` must be callable from any thread (re-entrant).

### 3.3 IamSecurityController

Access control per principal, service and method with default deny. Roles are stored with
a policy for the audit and do not take part in the decision.

**Policy evaluation (hot path, O(n), n ≤ 64):**
```
for each PolicyEntry p in policies_[]:
    if p.principalId == principalId
    AND p.serviceId  == serviceId
    AND (p.methodId  == 0xFFFF OR p.methodId == methodId):
        if every requested action bit is in p.allowed:
            → GRANT (audit log: kGranted)
        else:
            → DENY  (audit log: kDenied)   ← matched but wrong action
→ default DENY  (no matching policy)
```

The audit log is a lock-free SPSC ring buffer. `Authorise()` is the producer and is called
from one thread, the network receive thread. `DrainAuditLog()` is the consumer in the
diagnostic task. When the log is full (127 entries), new entries are counted and dropped.
The oldest entries stay, so that a flood of requests cannot erase its own beginning.

### 3.4 IpcBridge

The channel between the cores. All state visible to the M7 is written
through a sequence of:

```
1. Check the control block: magic, own head index, range of tail
2. Write IpcSlot fields (payload, serviceId, eventId, ...)
3. ApplyE2eHeader()              ← CRC-16 over bytes [2..147] and the Data ID
4. atomic_thread_fence(seq_cst)  ← DMB SY equivalent on Cortex-A53
5. ring_->head = nextHead        ← volatile write, now visible to M7
6. atomic_thread_fence(release)
```

The write index is kept in private memory and only copied to `ring_->head`. An index that
another bus master has changed is never used to address a slot; `Send()` then returns
`kE2eViolation` and writes nothing. `volatile` accesses and explicit fences give the
ordering between the cores.

### 3.5 SafetyArbitrator

Single periodic entry point `Arbitrate()`, called every 10 ms by the safety loop task.

**Arbitration cycle:**
```
ScanTimeouts()          overdue heartbeats, one fault count per overdue cycle
UpdateBitmasks()
required = max(ComputeRequiredState(), request of an external monitor)
if integrity violation reported: required = kEmergencyStop
if required != current:
    ExecuteTransition() → SendCommandToM7() → LogTransition() → notify listeners
else if the last command was not delivered:
    SendCommandToM7() again
```

`ComputeRequiredState()` is a pure function (reads only atomic state, writes
nothing). `RequestMinimumState()` lets a monitor outside the class, for example the SOTIF
plausibility gate, require a degraded state. The arbitrator combines it by maximum and stays
the only sender on the command channel. The matrix is checked for all combinations of the
five sensor domains in
[sotif-plausibility-gate](https://github.com/norxs-tech/sotif-plausibility-gate).

The health of a domain and the number of its faults since the last nominal report are one
64-bit atomic word. A report, a heartbeat and a timeout that arrive at the same moment
follow one another: a heartbeat never overwrites a fault that another thread reports.

### 3.6 RateLimiter

Token bucket per source: 32 sources, 20 tokens, 5 new tokens per millisecond. `Admit()`
runs before a packet is decoded. A source keeps its place until it has been silent for
5 s, and a full table refuses new sources. A place becomes visible to the other threads
when all its values are set.

### 3.7 DeadSubscriberMonitor

Every subscriber sends a heartbeat at least every 500 ms. `ScanAndEvict()` runs every
200 ms. It marks a subscriber after 500 ms of silence, removes it after 2000 ms and calls
the `DeadCallback` of the subscriber. The callback of the integration removes the
subscription with `SoaServiceManager::Unsubscribe()` and closes the connection.

## 4. Data Flow Pipeline

The integration supplies the receive task that chains the modules, and a concrete
`NetworkAdapter`. `tests/test_receive_chain.cpp` shows both for SOME/IP and runs the whole
inbound path, from a frame on the network to the command in the ring buffer.

### Inbound: from the perception computer to the Cortex-M7

```
Ethernet NIC (1000BASE-T1)
    │  raw UDP frame
    ▼
NetworkAdapter::Receive()         [WireFrame, 1472 bytes max]
    │  bounds-checked deserialization
    ▼
RateLimiter::Admit(clientId)      [Token Bucket: drop if empty]
    │  admitted packet
    ▼
NetworkAdapter::Deserialise()     [WireFrame → SoaEvent]
    │  SOME/IP header validation
    ▼
HseAdapter::VerifyMac()           [AES-128-CMAC via HSE]
    │  authenticated
    ▼
Freshness value of the client     [receive task of the integration]
    │  new
    ▼
IamSecurityController::Authorise() [principal × service × method]
    │  authorized
    ▼
SoaServiceManager::PublishEvent() [SPSC enqueue]
    │
    ▼  (main safety loop, 10ms period)
SoaServiceManager::ProcessEvents()
    │  fan-out to subscribers
    ├──→ SafetyArbitrator::IngestSoaEvent()
    │         │
    │         ▼
    │    SafetyArbitrator::Arbitrate()
    │         │  state transition
    │         ▼
    │    IpcBridge::Send()          [SoaEvent → IpcSlot + E2E]
    │         │  seq_cst fence
    │         ▼
    │    IpcRingBuffer (shared SRAM)
    │         │
    │         ▼
    │    Cortex-M7 Safety Supervisor (AUTOSAR ComM / WdgM)
    │
    └──→ DdsQosEnforcer::ValidateSample()
              └──→ DeadSubscriberMonitor::RecordHeartbeat()
```

### Outbound: answer of the Cortex-M7

```
M7 Safety Supervisor → IpcRingBuffer (tail advance)
    │  IpcBridge::VerifyE2e() on A53 side (optional diagnostic)
    ▼
SoaServiceManager::PublishEvent() (response event)
    │
    ▼
NetworkAdapter::Serialise() + Transmit()
    │
    ▼
Ethernet → perception computer
```

## 5. Concurrency Model

| Thread | Period | Runs on | Mutex usage |
|--------|--------|---------|-------------|
| Network receive IRQ/thread | Event-driven | A53 core 0 | None |
| Main safety loop | 10 ms | A53 core 1 | None |
| Diagnostic and maintenance task | 200 ms | A53 core 2 | None |
| RateLimiter refill task | 1 ms | A53 core 3 | None |

All cross-thread communication uses `std::atomic<T>` with an explicit memory order.
The ring buffer shared with the Cortex-M7 uses `volatile` accesses and fences.
No `std::mutex` is used.

**Functions and threads.** The functions of one row are called from one thread:

| Thread | Functions |
|--------|-----------|
| Start-up, before the other threads run | `Init()` of all modules, `RegisterRole()`, `AddPolicy()`, `RegisterProfile()`, `RegisterListener()` |
| Network receive thread | `RateLimiter::Admit()`, `HseAdapter`, `IamSecurityController::Authorise()`, `SoaServiceManager::PublishEvent()` |
| Main safety loop | `SoaServiceManager::ProcessEvents()`, `SafetyArbitrator::Arbitrate()`, `GetLastCommand()` and `DrainTransitionLog()`, `IpcBridge::Send()` |
| Refill task | `RateLimiter::RefillAll()` |
| Diagnostic and maintenance task | `SoaServiceManager::Subscribe()`, `Unsubscribe()` and the registry of the services, `DeadSubscriberMonitor::Register()`, `Deregister()` and `ScanAndEvict()`, `RateLimiter::EvictIdle()`, `IamSecurityController::DrainAuditLog()` |

These functions can be called from any thread:

- `SafetyArbitrator::IngestFault()`, `IngestSoaEvent()`, `RecordHeartbeat()`,
  `ReportIntegrityViolation()` and `RequestMinimumState()`
- `DeadSubscriberMonitor::RecordHeartbeat()`
- `DdsQosEnforcer::ValidateSample()` and `CheckDeadlines()`
- all functions that return a state or a counter: `GetCurrentState()`, `GetDomainHealth()`,
  `GetFaultBitmask()`, `GetActiveDomainBitmask()`, `GetTransitionCount()`, `GetStats()`,
  `ActiveSourceCount()`, `GetViolationCount()`, `LostAuditEntries()`

`tests/test_concurrency.cpp` calls the modules from these threads at the same time.

**SPSC producer/consumer assignments:**

| Ring buffer | Producer | Consumer |
|-------------|----------|----------|
| `SoaServiceManager::eventQueue_` | Network receive thread | Main safety loop |
| `IpcRingBuffer` (shared SRAM) | Main safety loop (A53) | M7 safety supervisor |
| `IamSecurityController::auditLog_` | `Authorise()` (network receive thread) | Diagnostic task |

## 6. AUTOSAR E2E Profile 5

Specified in AUTOSAR PRS_E2EProtocol. Applied to every `IpcSlot` written to the shared
ring buffer, with the header at offset 0.

### Header of the slot (8 bytes)

```
Offset  Size  Field      Defined by
  0     2B    crc        Profile 5, little endian
  2     1B    counter    Profile 5, starts at 0, wraps from 255 to 0
  3     1B    layoutId   this repository, version of the slot layout
  4     2B    length     this repository, sizeof(IpcSlot) = 148 bytes
  6     2B    reserved   0x0000
```

The Data ID (16 bit, `kIpcDataId` = 0x0A53) is implicit: it is part of the CRC and is not
transmitted. A slot of another channel is therefore rejected.

### CRC

`Crc_CalculateCRC16` of AUTOSAR SWS_CRCLibrary: polynomial 0x1021, start value 0xFFFF, no
reflection, no final XOR, check value 0x29B1 for "123456789". It is calculated over the
bytes [2..147] of the slot and then over the Data ID, low byte first. The 256-entry table
is generated at compile time.

The unit tests contain the check value and the example vector of PRS_E2EProtocol.

### Verification on the receiving side

`IpcBridge::VerifyE2e(slot, expectedCounter)` checks CRC and counter. The configuration of
an AUTOSAR E2E library for the same slot is:

| Parameter of `E2E_P05ConfigType` | Value |
|---|---|
| `Offset` | 0 |
| `DataLength` | 1184 bits (148 bytes) |
| `DataID` | 0x0A53 |
| `MaxDeltaCounter` | set by the integrator |

## 7. Safety Degradation Matrix

```
FAULT CONDITION                        REQUIRED STATE                SPEED CAP
─────────────────────────────────────────────────────────────────────────────
All sensors nominal                 →  kFullOperation               130 km/h
LiDAR failed, Radar OK              →  kRadarCameraFallback         100 km/h
Radar failed, LiDAR OK              →  kLidarCameraFallback         100 km/h
Camera failed                       →  kLidarRadarFallback           30 km/h
GNSS failed, IMU OK                 →  kDeadReckoningMode            30 km/h
IMU failed                          →  kReducedDynamics              30 km/h
LiDAR + Radar both failed           →  kMinimalRiskCondition         20 km/h
Mandatory domain, 3 faults or       →  kMinimalRiskCondition         20 km/h
  3 cycles with overdue heartbeat      (pull over + hazard lights, 10 s window)
ReportIntegrityViolation() called   →  kEmergencyStop                 0 km/h
No time base (clock failure)        →  kEmergencyStop                 0 km/h
RequestMinimumState(s) in force     →  the more severe of s and the state above

With several faults the most severe matching state applies. kEmergencyStop is latched:
the gateway has to be restarted.
```

### Physical Envelope Invariants (ROM constants, `constexpr`)

Range checks reject values outside these limits and values that are not finite.

| Constant | Value | Rationale |
|----------|-------|-----------|
| `kMaxSteeringAngleDeg` | 540° | Hard stop of the steering, ±1.5 turns of the steering wheel |
| `kMaxFrictionCoeff` | 1.05 | Dry asphalt upper bound (Pacejka model) |
| `kMinFrictionCoeff` | 0.10 | Black ice lower bound |
| `kMaxLateralAccelMps2` | 8.5 m/s² | Tire lateral limit (Kamm circle) |
| `kMaxLongitudinalDecelMps2` | 9.81 m/s² | 1g braking hard limit |
| `kMrcMaxSpeedKph` | 20 km/h | Speed cap of the minimal risk condition |
| `kSafeStateTransitionMs` | 50 ms | Timing budget of this design |
| `kMrcPullOverTimeMs` | 10,000 ms | MRC pull-over window |

## 8. Cybersecurity Architecture

### Threats and measures

| Threat | Countermeasure | Module |
|--------|---------------|--------|
| Spoofed SOME/IP client | AES-CMAC verification in the HSE | `HseAdapter::VerifyMac()` |
| Unauthorized service call | Policy check, default deny | `IamSecurityController::Authorise()` |
| Network flooding | Token Bucket rate limiting (20 burst, 5/ms refill) | `RateLimiter::Admit()` |
| Buffer overflow via malformed packet | Length-bounded deserialization, `payloadLen` check | `NetworkAdapter`, `IpcBridge::Send()` |
| Lost, repeated or corrupted slot on the IPC channel | E2E Profile 5 | `IpcBridge` |
| Replayed network message | Freshness value inside the authenticated data, checked by the receive task after the MAC | Integration, example in `tests/test_receive_chain.cpp` |
| Firmware tampering | Secure boot of the HSE, configured by the integrator | Hardware |
| Erasing the traces of an attack by a flood of requests | Oldest entries are kept, lost entries are counted | `IamSecurityController` |
| Table exhaustion (new sources) | Fail-secure: deny on full table | `RateLimiter` |

### Order of the checks

The receive task of the integration has to pass every packet through these checks:

```
[NIC] → RateLimiter → HseAdapter::VerifyMac → freshness → IamSecurityController → [SOA pipeline]
             ↑                  ↑                 ↑                  ↑
          DROP if            DROP if           DROP if            DROP if
        no token or         MAC wrong          repeated         unauthorized
        table full         or no answer
```

`HseAdapter` fails closed: only the success code of the HSE, received for the current
request, is reported as success. A missing, late or unknown answer is an error.

## 9. Memory Layout

### IpcSlot (148 bytes, verified by `static_assert`)

```
Offset  Size  Field
  0     8B    E2eProfile5Header (crc[2], counter[1], layoutId[1], length[2], reserved[2])
  8     2B    serviceId
 10     2B    eventId
 12     4B    sessionId
 16     1B    payloadLen
 17     3B    reserved[3]
 20   128B    payload[128]
────────────────
Total: 148 bytes
```

### IpcRingBuffer (shared SRAM, ≤ 8 KB, verified by `static_assert`)

```
Offset   Size   Field
  0       4B    head (volatile uint32_t, written by A53)
  4       4B    tail (volatile uint32_t, written by M7)
  8       4B    magic (0xA53CA53C)
 12       4B    pad
 16    4736B    slots[32] (32 × 148 bytes)
────────────────
Total: 4752 bytes (< 8 KB budget)
```

### SafeStateCommand (24 bytes, verified by `static_assert`)

```
Offset  Size  Field
  0     4B    magic      (0x5AFE0001)
  4     1B    state      (SafeState enum)
  5     1B    activeDomains
  6     1B    faultBitmask
  7     1B    reserved
  8     4B    maxSpeedKph  (float)
 12     4B    maxDecelMps2 (float)
 16     4B    transitionMs (uint32)
 20     4B    sequenceNum  (uint32)
────────────────
Total: 24 bytes
```

## 10. Standards

| Source | Subject | Implementation |
|-------------------|--------|----------------|
| ISO 26262-4:2018, clause 6 | Technical safety concept, safe states | Degradation matrix of `SafetyArbitrator` |
| ISO 26262-6:2018, clause 9 | Software unit verification | `tests/` |
| AUTOSAR PRS_E2EProtocol | E2E Profile 5 | `IpcBridge` |
| AUTOSAR SWS_CRCLibrary | CRC-16 | `IpcBridge::ComputeCrc16()` |
| UN R155, 7.3.7 | Detection of and forensic data on attacks | Audit log of `IamSecurityController` |
| UN R155, Annex 5 | Threat: denial of service through message floods | `RateLimiter` |
| ISO/SAE 21434:2021, clause 15 | Threat analysis and risk assessment | Section 8, input for the TARA of the integrator |
| POSIX.1-2008 | `clock_gettime(CLOCK_MONOTONIC)` | All time stamps |

The references name the subject a module contributes to. They are not a statement of
conformity.

