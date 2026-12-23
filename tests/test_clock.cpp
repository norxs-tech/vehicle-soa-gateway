// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_clock.cpp
 * @brief       Replacement of clock_gettime() for the test programs, see test_clock.hpp.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, POSIX
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "test_clock.hpp"

#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

namespace {

struct State {
    bool          manual       { false };
    bool          failing      { false };
    std::int64_t  nowMs        { 0 };
    std::uint32_t readingsLeft { 0U };
    std::int64_t  pendingMs    { 0 };
};

State g_clock{};

} // namespace

ManualClock::ManualClock() noexcept {
    g_clock        = State{};
    g_clock.manual = true;
    g_clock.nowMs  = 3600000;
}

ManualClock::~ManualClock() noexcept {
    g_clock = State{};
}

void ManualClock::Advance(std::int64_t ms) noexcept {
    g_clock.nowMs += ms;
}

void ManualClock::AdvanceAfter(std::uint32_t readings, std::int64_t ms) noexcept {
    g_clock.readingsLeft = readings;
    g_clock.pendingMs    = ms;
}

void ManualClock::SetFailing(bool failing) noexcept {
    g_clock.failing = failing;
}

// The definition in the program takes precedence over the one in the C library.
extern "C" int clock_gettime(clockid_t id, struct timespec* out) noexcept {
    if ((!g_clock.manual) || (id != CLOCK_MONOTONIC)) {
        return static_cast<int>(syscall(SYS_clock_gettime, id, out));
    }
    if (g_clock.failing) {
        return -1;
    }
    out->tv_sec  = static_cast<time_t>(g_clock.nowMs / 1000);
    out->tv_nsec = static_cast<long>((g_clock.nowMs % 1000) * 1000000);
    if (g_clock.readingsLeft > 0U) {
        --g_clock.readingsLeft;
        if (g_clock.readingsLeft == 0U) {
            g_clock.nowMs += g_clock.pendingMs;
        }
    }
    return 0;
}
