# Verification Report: norxs SOA Gateway v2.2.6

**norxs Technology LLC**

| Item | Value |
|---|---|
| Report date | 2026-12-29 |
| Source under test | `include/` (9 headers) and `src/` (8 translation units) |
| Build configuration | GCC and Clang, `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -fno-exceptions -fno-rtti`, C++14 |
| Platforms | Linux on x86_64 and on aarch64 |
| Test framework | GoogleTest |

## 1. Unit Test Results

| Suite | Executable | Cases | Passed | Failed |
|---|---|---|---|---|
| SoaServiceManager, IamSecurityController, IpcBridge, RateLimiter, DdsQosPolicy, DeadSubscriberMonitor, Result types | `soa_gateway_tests` | 116 | **116** | 0 |
| HseAdapter with a model of the messaging unit | `soa_gateway_tests` | 16 | **16** | 0 |
| Receive path: from a SOME/IP frame on the network to the command in the ring buffer | `soa_gateway_tests` | 8 | **8** | 0 |
| SafetyArbitrator: degradation matrix, timeouts, emergency stop, external request, delivery of commands, range checks | `safety_arbitrator_tests` | 80 | **80** | 0 |
| Modules on several threads | `concurrency_tests` | 12 | **12** | 0 |
| **Total** | | **232** | **232** | **0** |

The tests also pass with AddressSanitizer and UndefinedBehaviorSanitizer, and on a 64-bit Arm
processor with GCC 13, optimized for the Cortex-A53. CI stores the GoogleTest XML reports as
workflow artifacts on every push. Every release contains the results of both platforms.

Known answers from outside this repository:

| Check | Source | Value |
|---|---|---|
| CRC-16 of "123456789" | AUTOSAR SWS_CRCLibrary | 0x29B1 |
| E2E Profile 5, Data ID 0x1234, 8 zero bytes, counter 0 | AUTOSAR PRS_E2EProtocol | 1C CA 00 … |

### Receive path

`tests/test_receive_chain.cpp` connects the modules in the order of section 4 of the
[architecture](architecture.md) with a SOME/IP adapter. It shows:

- a sensor fault in a frame becomes the command that the Cortex-M7 reads, with a valid E2E header;
- a frame with one changed byte, of another length or sent a second time is refused;
- a client without permission is refused, and the refusal is in the audit log;
- of 1000 forged frames at one moment, 20 reach the HSE, and the fault report of another client
  behind them leads to its command in the same cycle.

### Threads

`tests/test_concurrency.cpp` runs the functions on the threads of section 5 of the
[architecture](architecture.md) at the same time. ThreadSanitizer finds no data race on x86_64 and
aarch64. `IpcBridge` uses `volatile` accesses and fences for the memory it shares with the Cortex-M7,
which ThreadSanitizer does not follow. Its test compares every slot that the reading thread receives.

Seventeen errors in the order of the memory accesses and in the atomic operations were put into the
code, one at a time. The tests found 14 of them. The other three have no harmful effect: the event
queue keeps one place empty, so that a place given back too early is not overwritten; a subscriber
is registered and removed by the same thread; a timeout at the moment of a recovery counts as a
fault until the next heartbeat.

### Fuzzing

`tests/fuzz_safety_path.cpp` drives the path from a sensor-health message to the command in
the shared memory with arbitrary messages, requests, reading patterns and foreign writes into
the shared memory. CI runs it for 120 seconds with AddressSanitizer and
UndefinedBehaviorSanitizer. It checks these properties:

- the commanded state is never less severe than the failed domains and the external request
  demand, and the emergency stop stays latched;
- every command reaches the consumer once, in order and with a valid E2E header, or the
  failure is reported in every cycle until the command is in the ring;
- a message with an unknown domain or health value is refused;
- damaged shared memory never leads to an access outside the ring.

Seven faults put into the code on purpose, each of them violating one of these properties, are
all found.

## 2. Structural Coverage

| Metric | Tool | Result |
|---|---|---|
| Line coverage | gcovr | **99.9 %** (1128 of 1129) |
| Function coverage | gcovr | **100 %** (130 of 130) |
| Branch coverage | gcovr | **99.5 %** (554 of 557) |
| MC/DC, decisions with several conditions | Clang 18 | **51 of 51** conditions |
| Decisions with one condition, true and false | Clang 18 | **214 of 217** |
| Conditions replaced by true and by false, one at a time | unit tests | **517 of 526** errors found |

The [coverage record](coverage-record.md) gives the reason for the three open decisions, lists
the cases that need fault injection, and names the replaced conditions without an effect.

## 3. Static Analysis

| Tool | Configuration | Findings |
|---|---|---|
| cppcheck | `--enable=all --std=c++14` | **0** |
| GCC | `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror` | **0** warnings |

## 4. Pattern Scan (source without comments)

| Forbidden pattern | Occurrences |
|---|---|
| `try` / `catch` / `throw` | 0 |
| `std::mutex` / `lock_guard` / `unique_lock` | 0 |
| heap allocation (`new`, `malloc`, `calloc`) | 0 |
| dynamic containers (`std::vector`, `std::map`, …) | 0 |
| owning smart pointers | 0 |

## 5. Scope of this Report

The report covers the tests on Linux and the static checks. The integrator checks on the ECU:

- the properties of the S32G: HSE, attributes of the shared memory, timing
- the receive task and the network adapter of the integration
- the exchange with the AUTOSAR E2E library on the Cortex-M7

## 6. Reproduction

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTS=ON -DENABLE_COVERAGE=ON
cmake --build build --parallel
./build/soa_gateway_tests && ./build/safety_arbitrator_tests && ./build/concurrency_tests
gcovr --root . --filter 'src/' --filter 'include/' \
      --exclude-unreachable-branches --print-summary build
python3 tools/check_mcdc.py    # needs Clang 18 and LLVM 18
```

(c) 2026 norxs Technology LLC
