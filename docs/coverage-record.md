# Coverage Record

**Tools:** Clang 18, `-fcoverage-mcdc`, `tools/check_mcdc.py`
**Scope:** `src/` and `include/`, unit tests on the host

| Decisions | Version 2.1.2 | Version 2.2.2 |
|---|---:|---:|
| With several conditions: conditions with MC/DC | 37 of 55 | **55 of 55** |
| With one condition: true and false | 131 of 206 | **203 of 207** |

CI runs the tool on every push. It fails if a condition is open that is not in the table below, and
also if a decision of the table is complete.

## Open decisions

All of them have one condition.

| File | Decision | Reason |
|---|---|---|
| `src/IpcBridge.cpp` | `ring_ == nullptr` | `Init()` refuses a null pointer and the member is `const`. The check protects `Send()` if this is changed |
| `src/RateLimiter.cpp` | `bucket.tokens.compare_exchange_weak(current, updated, std::memory_order_relaxed, std::memory_order_relaxed)` | False only if another thread changes the bucket at this moment. Not reproducible in a test with one thread |
| `src/RateLimiter.cpp` | `bucket.tokens.compare_exchange_weak(current, current - 1, std::memory_order_release, std::memory_order_relaxed)` | As above |
| `src/SafetyArbitrator.cpp` | `dom.faultCount.compare_exchange_weak(count, count + 1U, std::memory_order_relaxed, std::memory_order_relaxed)` | As above, for the fault counter |

## Reached only by fault injection

No caller can cause these cases. The tests change a private member through
`tests/fault_injection.hpp`; the production code is the same as without the tests.

| Function | Fault |
|---|---|
| `SoaServiceManager::ProcessEvents()` | The handler of a subscriber is a null pointer |
| `SoaServiceManager::OfferService()` | State `kRequested`, which no function sets yet |
| `DdsQosEnforcer::CheckDeadlines()`, `ValidateSample()` | The entry of a registered topic is inactive |
| `DeadSubscriberMonitor::ScanAndEvict()`, `GetStats()` | Null pointer as callback, unknown health value |
| `IamSecurityController::Authorise()` | The counter of the lost audit entries is at its limit |
| `SafetyArbitrator::IngestFault()` | The fault counter is at its limit |
| `SafetyArbitrator::Arbitrate()` | No IPC bridge, null pointer as listener, unknown requested state |

A clock that stands still, runs backwards or fails is simulated in `tests/test_clock.cpp`.

## Check of the tests

Coverage shows that a condition was exercised, not that a test would notice an error in it. Each of
the 18 conditions that were open before was therefore replaced by a constant, one at a time. The
tests found 17 of them; those of version 2.1.2 had found one. The other one is `bufferSize == 0U` in
`SafetyArbitrator::DrainTransitionLog()`: without it, the function copies nothing and returns 0 as
well.

## Not measured

- Coverage on the Cortex-A53 and the Cortex-M7.
- Concurrent calls from several threads.
- The fitness of compiler and llvm-cov for this purpose (ISO 26262-8, clause 11).
