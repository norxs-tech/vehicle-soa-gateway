// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_clock.hpp
 * @brief       Clock under the control of a test. The modules read CLOCK_MONOTONIC; the
 *              test programs replace clock_gettime(), so that timeouts, a clock that runs
 *              backwards and a clock that fails need neither waiting nor luck.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, POSIX
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_SOA_TEST_CLOCK_HPP
#define NORXS_SOA_TEST_CLOCK_HPP

#include <cstdint>

/// While an object of this class exists, CLOCK_MONOTONIC stands still at one hour and moves
/// only on request. Afterwards the clock of the host is used again. Every thread sees the same
/// time; AdvanceAfter() is for tests with one thread.
class ManualClock final {
public:
    ManualClock() noexcept;
    ~ManualClock() noexcept;

    ManualClock(ManualClock const&)            = delete;
    ManualClock& operator=(ManualClock const&) = delete;
    ManualClock(ManualClock&&)                 = delete;
    ManualClock& operator=(ManualClock&&)      = delete;

    /// Move the time. A negative value sets the clock back.
    void Advance(std::int64_t ms) noexcept;

    /// Move the time by ms once it has been read `readings` more times.
    void AdvanceAfter(std::uint32_t readings, std::int64_t ms) noexcept;

    /// clock_gettime() returns an error.
    void SetFailing(bool failing) noexcept;
};

#endif // NORXS_SOA_TEST_CLOCK_HPP
