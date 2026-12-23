# Verification Report: norxs SOA Gateway v2.2.2

**norxs Technology LLC**

| Item | Value |
|---|---|
| Report date | 2026-12-24 |
| Source under test | `include/` (9 headers) and `src/` (8 translation units) |
| Build configuration | GCC, `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -fno-exceptions -fno-rtti`, C++14, host build |
| Test framework | GoogleTest |

## 1. Unit Test Results

| Suite | Executable | Cases | Passed | Failed |
|---|---|---|---|---|
| SoaServiceManager, IamSecurityController, IpcBridge, RateLimiter, DdsQosPolicy, DeadSubscriberMonitor, Result types | `soa_gateway_tests` | 107 | **107** | 0 |
| HseAdapter against a simulated messaging unit | `soa_gateway_tests` | 14 | **14** | 0 |
| SafetyArbitrator: degradation matrix, timeouts, emergency stop, external request, delivery of commands, range checks | `safety_arbitrator_tests` | 76 | **76** | 0 |
| **Total** | | **197** | **197** | **0** |

The tests also pass with AddressSanitizer and UndefinedBehaviorSanitizer. CI stores the
GoogleTest XML reports as workflow artifacts on every push.

Known answers from outside this repository:

| Check | Source | Value |
|---|---|---|
| CRC-16 of "123456789" | AUTOSAR SWS_CRCLibrary | 0x29B1 |
| E2E Profile 5, Data ID 0x1234, 8 zero bytes, counter 0 | AUTOSAR PRS_E2EProtocol | 1C CA 00 … |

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

## 2. Structural Coverage (host build)

| Metric | Tool | Result |
|---|---|---|
| Line coverage | gcovr | **99.8 %** (1105 / 1107) |
| Function coverage | gcovr | **100 %** (119 / 119) |
| Branch coverage | gcovr | **99.3 %** (541 / 545) |
| MC/DC, decisions with several conditions | Clang 18 | **55 of 55** conditions |
| Decisions with one condition, true and false | Clang 18 | **203 of 207** |

The [coverage record](coverage-record.md) gives the reason for the four open decisions and lists
the cases that need fault injection.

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

## 5. Not Covered

- Execution on the S32G: HSE, shared memory attributes, timing
- Integration of the modules in a receive task
- Interoperability with the AUTOSAR E2E library on the Cortex-M7 beyond the example vector

## 6. Reproduction

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTS=ON -DENABLE_COVERAGE=ON
cmake --build build --parallel
./build/soa_gateway_tests && ./build/safety_arbitrator_tests
gcovr --root . --filter 'src/' --filter 'include/' \
      --exclude-unreachable-branches --print-summary build
python3 tools/check_mcdc.py    # needs Clang 18 and LLVM 18
```

(c) 2026 norxs Technology LLC
