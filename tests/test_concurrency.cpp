// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_concurrency.cpp
 * @brief       The threads of docs/architecture.md, section 5, run at the same time and call
 *              the modules as fast as they can. Each test checks that nothing is lost, arrives
 *              twice or is mixed up.
 *
 *              CI runs the tests on x86_64 and on aarch64, whose processors reorder memory
 *              accesses in different ways, and all except IpcBridge with ThreadSanitizer.
 *              The memory of IpcBridge is shared with C code on another core. It is therefore
 *              accessed through volatile and fences, which ThreadSanitizer does not follow.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, ISO 26262-6, POSIX
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include <gtest/gtest.h>

#include "../include/DdsQosPolicy.hpp"
#include "../include/DeadSubscriberMonitor.hpp"
#include "../include/IamSecurityController.hpp"
#include "../include/IpcBridge.hpp"
#include "../include/RateLimiter.hpp"
#include "../include/SafetyArbitrator.hpp"
#include "../include/SoaServiceManager.hpp"
#include "fault_injection.hpp"
#include "test_clock.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <pthread.h>
#include <signal.h>
#include <thread>
#include <utility>

using namespace norxs::soa;

struct DomainTable {
    using Type = std::array<DomainState, kMaxSensorDomains> SafetyArbitrator::*;
    friend Type MemberOf(DomainTable) noexcept;
};
template struct ExposeMember<DomainTable, &SafetyArbitrator::domains_>;

namespace {

constexpr std::uint32_t kRounds = 50000U; ///< Calls of a thread that runs freely
constexpr std::uint32_t kCycles = 5000U;  ///< Cycles of a thread that waits for another one

/// Runs functions at the same time, each in its own thread, and waits for all of them.
template <typename... Functions>
void InParallel(Functions&&... functions) {
    std::array<std::thread, sizeof...(Functions)> threads{{
        std::thread(std::forward<Functions>(functions))...}};
    for (std::thread& thread : threads) {
        thread.join();
    }
}

/// Waits until another thread has finished a number of rounds. With two of them, it has begun
/// and finished at least one round since the call. It sees in this round what the caller has
/// written before: the other thread adds to the value that the addition of zero has written.
void WaitForRounds(std::atomic<std::uint32_t>& rounds, std::uint32_t count = 2U) {
    std::uint32_t const before = rounds.fetch_add(0U);
    for (std::uint32_t i = 0U; (rounds.load() - before) < count; ++i) {
        if (i > 1000U) {
            std::this_thread::yield(); // The other thread can need this processor.
        }
    }
}

} // namespace

// =============================================================================
// SoaServiceManager: network receive thread and main safety loop
// =============================================================================

namespace {

std::uint32_t g_eventCount{ 0U };
bool          g_eventsAreRight{ true };

void CheckEvent(SoaEvent const& event) {
    bool right = (event.sessionId == g_eventCount) && (event.payloadLen == 255U);
    for (std::uint8_t const byte : event.payload) {
        right = right && (byte == static_cast<std::uint8_t>(g_eventCount));
    }
    g_eventsAreRight = g_eventsAreRight && right;
    ++g_eventCount;
}

} // namespace

TEST(ServiceManagerThreads, EveryEventArrivesOnceAndInOrder) {
    g_eventCount     = 0U;
    g_eventsAreRight = true;
    SoaServiceManager manager;
    ASSERT_TRUE(manager.Init().ok);
    ASSERT_TRUE(manager.Subscribe(0x0101U, 0x8001U, CheckEvent).ok);

    std::atomic<bool> sending{ true };
    InParallel(
        [&] {
            SoaEvent event{};
            event.serviceId  = 0x0101U;
            event.eventId    = 0x8001U;
            event.payloadLen = 255U;
            for (std::uint32_t i = 0U; i < kRounds; ++i) {
                event.sessionId = i;
                std::memset(event.payload, static_cast<int>(i & 0xFFU), sizeof(event.payload));
                while (!manager.PublishEvent(event).ok) {
                    std::this_thread::yield();
                }
            }
            sending.store(false);
        },
        [&] {
            while (sending.load()) {
                manager.ProcessEvents();
            }
            manager.ProcessEvents();
        });

    EXPECT_TRUE(g_eventsAreRight);
    EXPECT_EQ(g_eventCount, kRounds);
}

namespace {

constexpr std::size_t                          kEventKinds = 4U;
std::array<std::atomic<std::uint32_t>, kEventKinds> g_calls{};
std::atomic<std::uint32_t>                     g_wrongCalls{ 0U };

template <std::size_t kind>
void CountCall(SoaEvent const& event) {
    g_wrongCalls.fetch_add((event.eventId == kind) ? 0U : 1U);
    g_calls[kind].fetch_add(1U);
}

constexpr std::array<EventHandler, kEventKinds> kCountCall{
    { CountCall<0U>, CountCall<1U>, CountCall<2U>, CountCall<3U> } };

} // namespace

TEST(ServiceManagerThreads, SubscribersComeAndGoWhileEventsArrive) {
    SoaServiceManager manager;
    ASSERT_TRUE(manager.Init().ok);

    std::atomic<bool>          running{ true };
    std::atomic<std::uint32_t> rounds{ 0U };
    std::uint32_t              refused{ 0U };
    std::uint32_t              late{ 0U };
    InParallel(
        [&] {
            SoaEvent event{};
            event.serviceId = 0x0101U;
            for (std::uint32_t i = 0U; running.load(); ++i) {
                event.eventId = static_cast<std::uint16_t>(i % kEventKinds);
                if (!manager.PublishEvent(event).ok) {
                    std::this_thread::yield();
                }
            }
        },
        [&] {
            while (running.load()) {
                manager.ProcessEvents();
                rounds.fetch_add(1U);
            }
        },
        [&] {
            // A subscriber leaves, and the next one for another event comes at the same moment.
            std::size_t former = kEventKinds - 1U;
            for (std::uint32_t i = 0U; i < kCycles; ++i) {
                std::size_t const   kind    = i % kEventKinds;
                std::uint16_t const eventId = static_cast<std::uint16_t>(kind);
                std::uint32_t const before  = g_calls[kind].load();
                refused += manager.Subscribe(0x0101U, eventId, kCountCall[kind]).ok ? 0U : 1U;
                WaitForRounds(rounds);
                // From here on the former handler is not called any more.
                std::uint32_t const calls = g_calls[former].load();
                while (g_calls[kind].load() == before) {
                    std::this_thread::yield();
                }
                WaitForRounds(rounds);
                late += (g_calls[former].load() == calls) ? 0U : 1U;
                former = kind;
                refused += manager.Unsubscribe(0x0101U, eventId, kCountCall[kind]).ok ? 0U : 1U;
            }
            running.store(false);
        });

    EXPECT_EQ(refused, 0U);
    EXPECT_EQ(late, 0U);
    EXPECT_EQ(g_wrongCalls.load(), 0U);
}

// =============================================================================
// IamSecurityController: network receive thread and diagnostic task
// =============================================================================

TEST(AuditLogThreads, EveryDecisionIsInTheAuditLogOrCountedAsLost) {
    static_assert(kRounds <= 0x10000U, "The method ID is the number of the call");
    IamSecurityController iam;
    ASSERT_TRUE(iam.Init().ok);
    PolicyEntry policy{};
    policy.principalId = 1U;
    policy.serviceId   = 0x0101U;
    policy.methodId    = 0xFFFFU;
    policy.allowed     = AccessAction::kRead;
    ASSERT_TRUE(iam.AddPolicy(policy).ok);

    std::atomic<bool> running{ true };
    std::uint32_t     wrongAnswers{ 0U };
    std::uint32_t     entries{ 0U };
    std::uint32_t     wrongEntries{ 0U };
    InParallel(
        [&] {
            // The second principal has no policy.
            for (std::uint32_t i = 0U; i < kRounds; ++i) {
                bool const granted = iam.Authorise(1U + (i % 2U), 0x0101U,
                                                   static_cast<std::uint16_t>(i),
                                                   AccessAction::kRead).ok;
                wrongAnswers += (granted == ((i % 2U) == 0U)) ? 0U : 1U;
            }
            running.store(false);
        },
        [&] {
            std::array<AuditEntry, 16U> buffer{};
            std::uint32_t next = 0U;
            bool          last = false;
            while (!last) {
                last = !running.load(); // Everything written before is read in this round.
                std::uint8_t count = 0U;
                do {
                    count = iam.DrainAuditLog(buffer.data(), static_cast<std::uint8_t>(buffer.size()));
                    for (std::uint8_t i = 0U; i < count; ++i) {
                        AuditEntry const& entry = buffer[i];
                        bool const first    = (entry.principalId == 1U);
                        bool const complete = (entry.serviceId == 0x0101U) &&
                            (entry.principalId == (1U + (entry.methodId % 2U))) &&
                            (entry.result == (first ? AuditResult::kGranted : AuditResult::kDenied));
                        // Entries can be missing, but the order stays.
                        bool const inOrder = (entry.methodId >= next);
                        next = entry.methodId + 1U;
                        wrongEntries += (complete && inOrder) ? 0U : 1U;
                        ++entries;
                    }
                } while (count > 0U);
            }
        });

    EXPECT_EQ(wrongAnswers, 0U);
    EXPECT_EQ(wrongEntries, 0U);
    EXPECT_EQ(entries + iam.LostAuditEntries(), kRounds);
}

// =============================================================================
// RateLimiter: network receive thread, refill task and diagnostic task
// =============================================================================

TEST(RateLimiterThreads, TheRateLimitHoldsWhileTokensAreAdded) {
    ManualClock clock;
    RateLimiter limiter;
    ASSERT_TRUE(limiter.Init().ok);

    std::atomic<bool>          running{ true };
    std::atomic<std::uint32_t> packets{ 0U };
    std::uint32_t              admitted{ 0U };
    std::uint32_t              wrongStats{ 0U };
    InParallel(
        [&] {
            while (running.load()) {
                admitted += limiter.Admit(7U).ok ? 1U : 0U;
                packets.fetch_add(1U);
            }
        },
        [&] {
            // About as many packets as new tokens: the bucket is seldom empty or full.
            for (std::uint32_t ms = 0U; ms < kRounds; ++ms) {
                WaitForRounds(packets, static_cast<std::uint32_t>(kRefillRatePerMs));
                clock.Advance(1);
                limiter.RefillAll();
            }
            running.store(false);
        },
        [&] {
            while (running.load()) {
                RateLimiterStats stats{};
                if (limiter.GetStats(7U, stats) &&
                    ((stats.sourceId != 7U) || (stats.tokens < 0) || (stats.tokens > kBurstCapacity))) {
                    ++wrongStats;
                }
            }
        });

    EXPECT_LE(admitted, static_cast<std::uint32_t>(kBurstCapacity) +
                            (kRounds * static_cast<std::uint32_t>(kRefillRatePerMs)));
    EXPECT_EQ(wrongStats, 0U);
    RateLimiterStats stats{};
    ASSERT_TRUE(limiter.GetStats(7U, stats));
    EXPECT_EQ(stats.passCount, admitted);
    EXPECT_EQ(stats.dropCount, packets.load() - admitted);
}

TEST(RateLimiterThreads, SourcesComeAndGoWhileTheTableIsCleaned) {
    ManualClock clock;
    RateLimiter limiter;
    ASSERT_TRUE(limiter.Init().ok);

    // Every source has its own number. An even one sends one packet, an odd one 40.
    std::atomic<bool>          running{ true };
    std::atomic<std::uint32_t> rounds{ 0U };
    std::atomic<std::uint32_t> newest{ 0U };
    std::atomic<std::uint32_t> readings{ 0U };
    std::uint32_t              found{ 0U };
    std::uint32_t              wrongStats{ 0U };
    InParallel(
        [&] {
            for (std::uint32_t source = 1U; running.load();) {
                bool known = false;
                for (std::uint32_t i = 0U; i < (((source % 2U) == 0U) ? 1U : 40U); ++i) {
                    known = (limiter.Admit(source).error != ErrorCode::kRegistryFull);
                }
                if (known) {
                    newest.store(source);
                    ++source;
                }
                rounds.fetch_add(1U);
            }
        },
        [&] {
            for (std::uint32_t i = 0U; i < kCycles; ++i) {
                WaitForRounds(rounds);
                WaitForRounds(readings);
                clock.Advance(static_cast<std::int64_t>(kSourceEvictAfterMs / 4U));
                limiter.RefillAll();
                limiter.EvictIdle();
            }
            running.store(false);
        },
        [&] {
            while (running.load()) {
                std::uint32_t const last = newest.load() + 1U; // arrives at this moment
                for (std::uint32_t i = 0U; (i < 40U) && (i < last); ++i) {
                    std::uint32_t const source = last - i;
                    RateLimiterStats stats{};
                    if (limiter.GetStats(source, stats)) {
                        std::uint32_t const packets = stats.passCount + stats.dropCount;
                        bool const right = ((source % 2U) == 0U)
                            ? ((packets <= 1U) && (stats.tokens >= (kBurstCapacity - 1)))
                            : (packets <= 40U);
                        wrongStats += right ? 0U : 1U;
                        ++found;
                    }
                }
                wrongStats += (limiter.ActiveSourceCount() <= kMaxTrackedSources) ? 0U : 1U;
                readings.fetch_add(1U);
            }
        });
    EXPECT_GT(newest.load(), kMaxTrackedSources); // places were used again
    EXPECT_GT(found, 0U);
    EXPECT_EQ(wrongStats, 0U);

    // The table is complete: all places become free, and each of them can be used again.
    clock.Advance(static_cast<std::int64_t>(kSourceEvictAfterMs) + 1);
    limiter.EvictIdle();
    EXPECT_EQ(limiter.ActiveSourceCount(), 0U);
    for (std::uint32_t source = 1U; source <= kMaxTrackedSources; ++source) {
        EXPECT_TRUE(limiter.Admit(0x80000000U + source).ok);
    }
    EXPECT_EQ(limiter.ActiveSourceCount(), kMaxTrackedSources);
    EXPECT_EQ(limiter.Admit(0x90000000U).error, ErrorCode::kRegistryFull);
}

namespace {

/// What the signal changes while the test reads it.
struct Place {
    ManualClock clock;
    RateLimiter limiter;
};
Place*                     g_place{ nullptr };
std::atomic<std::uint32_t> g_source{ 0U };

/// The number of packets tells the sources apart. None of them empties its bucket.
std::uint32_t PacketsOf(std::uint32_t source) {
    return 1U + (source % static_cast<std::uint32_t>(kBurstCapacity - 1));
}

/// A signal calls it between any two instructions of the reading thread. It does what the
/// refill task and the network thread do: the source loses its place, and the next one takes it.
void ChangeHands(int) {
    g_place->clock.Advance(static_cast<std::int64_t>(kSourceEvictAfterMs) + 1);
    g_place->limiter.EvictIdle();
    std::uint32_t const next = g_source.load() + 1U;
    for (std::uint32_t i = 0U; i < PacketsOf(next); ++i) {
        static_cast<void>(g_place->limiter.Admit(next));
    }
    g_source.store(next);
}

} // namespace

TEST(RateLimiterThreads, AReportNeverMixesTwoSources) {
    auto const place = std::make_unique<Place>();
    ASSERT_TRUE(place->limiter.Init().ok);
    g_place = place.get();
    ChangeHands(SIGUSR1); // the first source

    struct sigaction action{};
    action.sa_handler = &ChangeHands;
    ASSERT_EQ(sigaction(SIGUSR1, &action, nullptr), 0);
    pthread_t const            reader = pthread_self();
    std::atomic<bool>          running{ true };
    std::atomic<std::uint32_t> readings{ 0U };
    std::thread                other([&] {
        for (std::uint32_t i = 0U; i < kCycles; ++i) {
            WaitForRounds(readings);
            static_cast<void>(pthread_kill(reader, SIGUSR1));
        }
        running.store(false);
    });

    std::uint32_t changes{ 0U }; // of the place, in the middle of a call
    std::uint32_t wrongStats{ 0U };
    while (running.load()) {
        readings.fetch_add(1U);
        std::uint32_t const source = g_source.load();
        RateLimiterStats    stats{};
        if (place->limiter.GetStats(source, stats)) {
            bool const right = (stats.sourceId == source) && (stats.dropCount == 0U) &&
                (stats.passCount == PacketsOf(source)) &&
                (stats.tokens == (kBurstCapacity - static_cast<std::int32_t>(PacketsOf(source))));
            wrongStats += right ? 0U : 1U;
        } else if (stats.sourceId == source) {
            ++changes;
        }
    }
    other.join();
    static_cast<void>(signal(SIGUSR1, SIG_IGN)); // also for a signal that is still on its way
    EXPECT_GT(changes, 0U);
    EXPECT_EQ(wrongStats, 0U);
}

// =============================================================================
// DeadSubscriberMonitor: network receive thread, maintenance and diagnostic task
// =============================================================================

namespace {

std::uint32_t g_removedLiving{ 0U };
std::uint32_t g_removedSilent{ 0U };

void CountRemoved(std::uint16_t serviceId, std::uint16_t eventId) {
    if ((serviceId <= 4U) && (eventId == 1U)) {
        ++g_removedLiving;
    } else {
        ++g_removedSilent;
    }
}

} // namespace

TEST(SubscriberMonitorThreads, OnlySilentSubscribersAreRemoved) {
    g_removedLiving = 0U;
    g_removedSilent = 0U;
    ManualClock           clock;
    DeadSubscriberMonitor monitor;
    ASSERT_TRUE(monitor.Init().ok);
    for (std::uint16_t service = 1U; service <= 4U; ++service) {
        ASSERT_TRUE(monitor.Register(service, 1U, CountRemoved).ok);
    }

    std::atomic<bool>          running{ true };
    std::atomic<std::uint32_t> beats{ 0U };
    std::uint32_t              refusedBeats{ 0U };
    std::uint32_t              registered{ 0U };
    std::uint32_t              wrongStats{ 0U };
    InParallel(
        [&] {
            while (running.load()) {
                for (std::uint16_t service = 1U; service <= 4U; ++service) {
                    refusedBeats += monitor.RecordHeartbeat(service, 1U).ok ? 0U : 1U;
                }
                beats.fetch_add(1U);
            }
        },
        [&] {
            for (std::uint32_t i = 0U; i < kCycles; ++i) {
                WaitForRounds(beats);
                clock.Advance(kMonitorPeriodMs);
                // A new subscriber that never sends a heartbeat, in a place that was used before
                std::uint16_t const service = static_cast<std::uint16_t>(0x0100U + (i % 1000U));
                registered += monitor.Register(service, 2U, CountRemoved).ok ? 1U : 0U;
                static_cast<void>(monitor.ScanAndEvict());
            }
            running.store(false);
        },
        [&] {
            while (running.load()) {
                MonitorStats const stats = monitor.GetStats();
                if (stats.totalActive != static_cast<std::uint8_t>(
                        stats.totalAlive + stats.totalWarning + stats.totalDead)) {
                    ++wrongStats;
                }
            }
        });

    EXPECT_EQ(refusedBeats, 0U);
    EXPECT_EQ(g_removedLiving, 0U);
    EXPECT_EQ(registered, kCycles);
    EXPECT_EQ(wrongStats, 0U);
    clock.Advance(kDeadTimeoutMs + 1U);
    static_cast<void>(monitor.ScanAndEvict());
    EXPECT_EQ(g_removedSilent, registered);
    EXPECT_EQ(g_removedLiving, 4U);
    EXPECT_EQ(monitor.GetStats().totalActive, 0U);
}

// =============================================================================
// DdsQosEnforcer: network receive thread and main safety loop
// =============================================================================

TEST(DeadlineThreads, DeadlinesAreCheckedWhileSamplesArrive) {
    ManualClock    clock;
    DdsQosEnforcer qos;
    ASSERT_TRUE(qos.Init().ok);
    DdsQosProfile profile{};
    profile.deadlineMs = 10U;
    profile.topicId    = 1U; // sends
    ASSERT_TRUE(qos.RegisterProfile(profile).ok);
    profile.topicId    = 2U; // is silent
    ASSERT_TRUE(qos.RegisterProfile(profile).ok);

    std::atomic<bool>          running{ true };
    std::atomic<std::uint32_t> samples{ 0U };
    std::uint32_t              refusedSamples{ 0U };
    std::uint32_t              wrongResults{ 0U };
    InParallel(
        [&] {
            while (running.load()) {
                refusedSamples += qos.ValidateSample(1U, 8U).ok ? 0U : 1U;
                samples.fetch_add(1U);
            }
        },
        [&] {
            for (std::uint32_t i = 1U; i <= kCycles; ++i) {
                WaitForRounds(samples);
                clock.Advance(5);
                std::uint32_t late = 0U;
                bool const    ok   = qos.CheckDeadlines(late).ok;
                // The second topic is late from the third cycle on, after 15 ms.
                bool const right = (i < 3U) ? ok : ((!ok) && (late == 2U));
                wrongResults += right ? 0U : 1U;
            }
            running.store(false);
        });

    EXPECT_EQ(refusedSamples, 0U);
    EXPECT_EQ(wrongResults, 0U);
    EXPECT_EQ(qos.GetViolationCount(1U).value, 0U);
    EXPECT_EQ(qos.GetViolationCount(2U).value, kCycles - 2U);
}

// =============================================================================
// SafetyArbitrator: reports from any thread and the main safety loop
// =============================================================================

namespace {

VoidResult Report(SafetyArbitrator& arbitrator, SensorDomain domain, SensorHealth health) {
    SensorFaultEvent event{};
    event.domain = domain;
    event.health = health;
    return arbitrator.IngestFault(event);
}

/// Nobody reads the commands here. The arbitrator goes on when the channel is full.
class ArbitratorThreads : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_TRUE(bridge_.Init().ok);
        ASSERT_TRUE(arbitrator_.Init(0U).ok);
    }

    ManualClock      clock_;
    IpcRingBuffer    ring_{};
    IpcBridge        bridge_{ &ring_ };
    SafetyArbitrator arbitrator_{ &bridge_ };
};

} // namespace

TEST_F(ArbitratorThreads, AHeartbeatDoesNotHideAReportedFault) {
    std::atomic<bool>          running{ true };
    std::atomic<std::uint32_t> beats{ 0U };
    std::uint32_t              hidden{ 0U };
    InParallel(
        [&] {
            while (running.load()) {
                static_cast<void>(arbitrator_.RecordHeartbeat(SensorDomain::kRadar));
                beats.fetch_add(1U);
            }
        },
        [&] {
            for (std::uint32_t i = 0U; i < (4U * kCycles); ++i) {
                static_cast<void>(Report(arbitrator_, SensorDomain::kRadar, SensorHealth::kFailed));
                WaitForRounds(beats);
                if (arbitrator_.GetDomainHealth(SensorDomain::kRadar) != SensorHealth::kFailed) {
                    ++hidden;
                }
                static_cast<void>(Report(arbitrator_, SensorDomain::kRadar, SensorHealth::kNominal));
            }
            running.store(false);
        });

    EXPECT_EQ(hidden, 0U);
}

TEST_F(ArbitratorThreads, EveryReportOfAFaultCounts) {
    auto const report = [&] {
        for (std::uint32_t i = 0U; i < kRounds; ++i) {
            static_cast<void>(Report(arbitrator_, SensorDomain::kGnss, SensorHealth::kDegraded));
        }
    };
    InParallel(report, report, report);

    DomainState const& domain =
        (arbitrator_.*MemberOf(DomainTable{}))[static_cast<std::size_t>(SensorDomain::kGnss)];
    EXPECT_EQ(DomainState::FaultsOf(domain.status.load()), 3U * kRounds);
    EXPECT_EQ(arbitrator_.GetDomainHealth(SensorDomain::kGnss), SensorHealth::kDegraded);
}

TEST_F(ArbitratorThreads, ReportsAndRequestsReachTheMainLoop) {
    std::atomic<bool>          running{ true };
    std::atomic<std::uint32_t> cycles{ 0U };
    std::uint32_t              late{ 0U };
    std::uint32_t              wrongStates{ 0U };
    InParallel(
        [&] {
            while (running.load()) {
                for (std::uint8_t i = 0U; i < kNumSensorDomains; ++i) {
                    static_cast<void>(arbitrator_.RecordHeartbeat(static_cast<SensorDomain>(i)));
                }
                static_cast<void>(arbitrator_.Arbitrate());
                cycles.fetch_add(1U);
            }
        },
        [&] {
            // Each step has to be in force after the next complete cycle.
            for (std::uint32_t i = 0U; i < kCycles; ++i) {
                static_cast<void>(Report(arbitrator_, SensorDomain::kCamera, SensorHealth::kFailed));
                WaitForRounds(cycles);
                late += (arbitrator_.GetCurrentState() == SafeState::kLidarRadarFallback) ? 0U : 1U;
                static_cast<void>(arbitrator_.RequestMinimumState(SafeState::kMinimalRiskCondition));
                WaitForRounds(cycles);
                late += (arbitrator_.GetCurrentState() == SafeState::kMinimalRiskCondition) ? 0U : 1U;
                static_cast<void>(arbitrator_.RequestMinimumState(SafeState::kFullOperation));
                static_cast<void>(Report(arbitrator_, SensorDomain::kCamera, SensorHealth::kNominal));
                WaitForRounds(cycles);
                late += (arbitrator_.GetCurrentState() == SafeState::kFullOperation) ? 0U : 1U;
            }
            static_cast<void>(arbitrator_.ReportIntegrityViolation());
            WaitForRounds(cycles);
            running.store(false);
        },
        [&] {
            while (running.load()) {
                SafeState const state = arbitrator_.GetCurrentState();
                bool const known =
                    (state == SafeState::kFullOperation) || (state == SafeState::kLidarRadarFallback) ||
                    (state == SafeState::kMinimalRiskCondition) || (state == SafeState::kEmergencyStop);
                bool const onlyCamera = (arbitrator_.GetFaultBitmask() & 0xFBU) == 0U;
                wrongStates += (known && onlyCamera) ? 0U : 1U;
            }
        });

    EXPECT_EQ(late, 0U);
    EXPECT_EQ(wrongStates, 0U);
    EXPECT_EQ(arbitrator_.GetCurrentState(), SafeState::kEmergencyStop);
}

// =============================================================================
// IpcBridge: main safety loop and the safety core, whose part a thread takes over
// =============================================================================

namespace {
IpcRingBuffer g_ring{};
} // namespace

TEST(IpcBridgeThreads, EverySlotArrivesOnceInOrderAndComplete) {
    IpcBridge bridge(&g_ring);
    ASSERT_TRUE(bridge.Init().ok);

    std::uint32_t wrongAnswers{ 0U };
    std::uint32_t wrongSlots{ 0U };
    InParallel(
        [&] {
            SoaEvent event{};
            event.serviceId  = 0xFF00U;
            event.eventId    = 0xFF01U;
            event.payloadLen = static_cast<std::uint8_t>(kIpcPayloadBytes);
            for (std::uint32_t i = 0U; i < kRounds; ++i) {
                event.sessionId = i;
                std::memset(event.payload, static_cast<int>(i & 0xFFU), kIpcPayloadBytes);
                VoidResult sent = bridge.Send(event);
                while (!sent.ok) {
                    wrongAnswers += (sent.error == ErrorCode::kIpcBufferFull) ? 0U : 1U;
                    std::this_thread::yield();
                    sent = bridge.Send(event);
                }
            }
        },
        [&] {
            std::uint32_t tail = 0U;
            for (std::uint32_t i = 0U; i < kRounds; ++i) {
                while (g_ring.head == tail) {
                    std::this_thread::yield();
                }
                std::atomic_thread_fence(std::memory_order_acquire);
                IpcSlot const slot = g_ring.slots[tail];
                bool right = IpcBridge::VerifyE2e(slot, static_cast<std::uint8_t>(i)).ok &&
                             (slot.sessionId == i);
                for (std::uint8_t const byte : slot.payload) {
                    right = right && (byte == static_cast<std::uint8_t>(i));
                }
                wrongSlots += right ? 0U : 1U;
                std::atomic_thread_fence(std::memory_order_release);
                tail        = (tail + 1U) & kIpcRingSlotMask;
                g_ring.tail = tail;
            }
        });

    EXPECT_EQ(wrongAnswers, 0U);
    EXPECT_EQ(wrongSlots, 0U);
}
