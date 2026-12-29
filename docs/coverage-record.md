# Coverage Record

**Tools:** Clang 18, `-fcoverage-mcdc`, `tools/check_mcdc.py`
**Scope:** `src/` and `include/`, tests of the units and of the receive path, on the host

| Decisions | Result |
|---|---:|
| With several conditions: conditions with MC/DC | **51 of 51** |
| With one condition: true and false | **214 of 217** |

CI runs the tool on every push. It fails if a condition is open that is not in the table below, and
also if a decision of the table is complete.

## Open decisions

All of them are a compare-exchange in a loop. It fails only if another thread changes the value at
this moment. The thread tests (`tests/test_concurrency.cpp`) bring about this case. The coverage is
measured without them, so that every run gives the same result.

| File | Decision | Changed by another thread |
|---|---|---|
| `src/RateLimiter.cpp` | `bucket.tokens.compare_exchange_weak(current, updated, std::memory_order_relaxed, std::memory_order_relaxed)` | `Admit()` takes a token while `RefillAll()` adds some |
| `src/RateLimiter.cpp` | `bucket.tokens.compare_exchange_weak(current, current - 1, std::memory_order_release, std::memory_order_relaxed)` | `RefillAll()` adds tokens while `Admit()` takes one |
| `src/SafetyArbitrator.cpp` | `!dom.status.compare_exchange_weak(seen, next, std::memory_order_release, std::memory_order_relaxed)` | Two faults of a domain are reported at the same time |

## Reached only by fault injection

No caller can cause these cases. The tests change a private member through
`tests/fault_injection.hpp`; the production code is the same as without the tests.

| Function | Fault |
|---|---|
| `SoaServiceManager::ProcessEvents()` | The handler of a subscriber is a null pointer |
| `DdsQosEnforcer::CheckDeadlines()`, `ValidateSample()` | The entry of a registered topic is inactive |
| `DeadSubscriberMonitor::ScanAndEvict()`, `GetStats()` | Null pointer as callback, unknown health value |
| `IamSecurityController::Authorise()` | The counter of the lost audit entries is at its limit |
| `SafetyArbitrator::IngestFault()` | The fault counter is at its limit |
| `SafetyArbitrator::Arbitrate()` | No IPC bridge, null pointer as listener, unknown requested state |

`tests/test_clock.cpp` provides a clock that stands still, runs backwards or fails.

## Check of the tests

Coverage shows that a condition was exercised. Whether a test would notice an error in it is another
question: the conditions in `src/` were replaced by true and by false, one at a time. In 517 of 526
cases a test failed. The other nine change nothing that a caller can see:

| Condition | Replaced by | Why nothing changes |
|---|---|---|
| Loop in `Init()` of `DdsQosEnforcer`, `DeadSubscriberMonitor` and `RateLimiter` | false | Every place is free from the start, and gets its values when it is taken |
| `Init()` was called, in `SoaServiceManager::ProcessEvents()`, `DeadSubscriberMonitor::ScanAndEvict()`, `RateLimiter::RefillAll()` and `EvictIdle()` | true | Before `Init()` the queue and the tables are empty |
| `active`, in `RateLimiter::RefillAll()` | true | The tokens of a free place are set again when a source takes it |
| `active`, in `RateLimiter::EvictIdle()` | true | A free place is freed once more |

## Scope

The figures are those of the host. The vehicle programme measures the coverage of its integration on
the Cortex-A53 and the Cortex-M7, and qualifies the compiler and llvm-cov for this use
(ISO 26262-8, clause 11).
