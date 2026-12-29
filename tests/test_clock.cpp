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

#include <atomic>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

namespace {

std::atomic<bool>          g_manual{ false };
std::atomic<bool>          g_failing{ false };
std::atomic<std::int64_t>  g_nowMs{ 0 };
std::atomic<std::uint32_t> g_readingsLeft{ 0U };
std::atomic<std::int64_t>  g_pendingMs{ 0 };

} // namespace

ManualClock::ManualClock() noexcept {
    g_failing.store(false);
    g_readingsLeft.store(0U);
    g_nowMs.store(3600000);
    g_manual.store(true);
}

ManualClock::~ManualClock() noexcept {
    g_manual.store(false);
}

void ManualClock::Advance(std::int64_t ms) noexcept {
    g_nowMs.fetch_add(ms);
}

void ManualClock::AdvanceAfter(std::uint32_t readings, std::int64_t ms) noexcept {
    g_pendingMs.store(ms);
    g_readingsLeft.store(readings);
}

void ManualClock::SetFailing(bool failing) noexcept {
    g_failing.store(failing);
}

// The definition in the program takes precedence over the one in the C library.
extern "C" int clock_gettime(clockid_t id, struct timespec* out) noexcept {
    if ((!g_manual.load()) || (id != CLOCK_MONOTONIC)) {
        return static_cast<int>(syscall(SYS_clock_gettime, id, out));
    }
    if (g_failing.load()) {
        return -1;
    }
    std::int64_t const now = g_nowMs.load();
    out->tv_sec  = static_cast<time_t>(now / 1000);
    out->tv_nsec = static_cast<long>((now % 1000) * 1000000);
    if ((g_readingsLeft.load() > 0U) && (g_readingsLeft.fetch_sub(1U) == 1U)) {
        g_nowMs.fetch_add(g_pendingMs.load());
    }
    return 0;
}
