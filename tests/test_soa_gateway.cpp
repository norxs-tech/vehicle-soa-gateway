// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_soa_gateway.cpp
 * @brief       Unit test suite for the norxs SOA Gateway reference implementation.
 *              Covers the core modules. SafetyArbitrator and HseAdapter have their
 *              own test files.
 *
 *              Test framework: GoogleTest (gtest) v1.14+
 *              Build:  cmake -DBUILD_TESTS=ON ..
 *                      make soa_gateway_tests
 *                      ./soa_gateway_tests --gtest_output=xml:report.xml
 *
 *              Coverage measurement:
 *                  gcov / lcov: build with -fprofile-arcs -ftest-coverage
 *                  genhtml lcov.info -o coverage_html/
 *
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, ISO 26262, UN R155
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#include <unistd.h>
#include <gtest/gtest.h>
#include <cstring>
#include <array>
#include <atomic>
#include <memory>

#include "SoaServiceManager.hpp"
#include "IamSecurityController.hpp"
#include "IpcBridge.hpp"
#include "RateLimiter.hpp"
#include "DdsQosPolicy.hpp"
#include "DeadSubscriberMonitor.hpp"
#include "fault_injection.hpp"
#include "test_clock.hpp"

using namespace norxs::soa;

// =============================================================================
// Helpers
// =============================================================================

static ServiceDescriptor MakeDesc(std::uint16_t svcId,
                                   std::uint16_t instId,
                                   char const*   name) noexcept {
    ServiceDescriptor d{};
    d.serviceId  = svcId;
    d.instanceId = instId;
    d.majorVersion = 1U;
    d.minorVersion = 0U;
    std::strncpy(d.name, name, sizeof(d.name) - 1U);
    return d;
}

static SoaEvent MakeEvent(std::uint16_t svcId,
                           std::uint16_t evtId,
                           std::uint8_t  len) noexcept {
    SoaEvent e{};
    e.serviceId  = svcId;
    e.eventId    = evtId;
    e.sessionId  = 0xDEADBEEFU;
    e.payloadLen = len;
    for (std::uint8_t i = 0U; i < len; ++i) {
        e.payload[i] = static_cast<std::uint8_t>(i + 1U);
    }
    return e;
}

// Memory in the place of the SRAM that the gateway shares with the Cortex-M7
alignas(64) static std::array<std::uint8_t, sizeof(IpcRingBuffer)> g_sram{};

static IpcRingBuffer* SramPtr() noexcept {
    return reinterpret_cast<IpcRingBuffer*>(g_sram.data());
}

// Private members in which the tests place a fault
struct SubscriberTable {
    using Type = std::array<SubscriberEntry, kMaxSubscribers> SoaServiceManager::*;
    friend Type MemberOf(SubscriberTable) noexcept;
};
template struct ExposeMember<SubscriberTable, &SoaServiceManager::subscribers_>;

struct DeadlineTable {
    using Type = std::array<DeadlineState, kMaxQosProfiles> DdsQosEnforcer::*;
    friend Type MemberOf(DeadlineTable) noexcept;
};
template struct ExposeMember<DeadlineTable, &DdsQosEnforcer::deadlines_>;

struct LivenessTable {
    using Type = std::array<LivenessEntry, kMaxMonitoredSubs> DeadSubscriberMonitor::*;
    friend Type MemberOf(LivenessTable) noexcept;
};
template struct ExposeMember<LivenessTable, &DeadSubscriberMonitor::entries_>;

struct LostAuditEntriesCount {
    using Type = std::atomic<std::uint32_t> IamSecurityController::*;
    friend Type MemberOf(LostAuditEntriesCount) noexcept;
};
template struct ExposeMember<LostAuditEntriesCount, &IamSecurityController::auditLost_>;

// =============================================================================
// TEST SUITE 1: SoaServiceManager
// =============================================================================

class SoaServiceManagerTest : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_TRUE(mgr_.Init().ok);
    }
    SoaServiceManager mgr_;
};

// --- Init ---

TEST_F(SoaServiceManagerTest, DoubleInitReturnsAlreadyRegistered) {
    VoidResult r = mgr_.Init();
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kAlreadyRegistered);
}

// --- RegisterService ---

TEST_F(SoaServiceManagerTest, RegisterSingleService) {
    auto r = mgr_.RegisterService(MakeDesc(0x0101U, 0x0001U, "SteeringService"));
    EXPECT_TRUE(r.ok);
}

TEST_F(SoaServiceManagerTest, RegisterDuplicateServiceFails) {
    mgr_.RegisterService(MakeDesc(0x0101U, 0x0001U, "SteeringService"));
    auto r = mgr_.RegisterService(MakeDesc(0x0101U, 0x0001U, "SteeringService"));
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kAlreadyRegistered);
}

TEST_F(SoaServiceManagerTest, RegisterUpToMaxServices) {
    for (std::uint8_t i = 0U; i < kMaxServices; ++i) {
        auto r = mgr_.RegisterService(
            MakeDesc(static_cast<std::uint16_t>(0x0100U + i),
                     0x0001U, "svc"));
        EXPECT_TRUE(r.ok) << "Failed at index " << static_cast<int>(i);
    }
}

TEST_F(SoaServiceManagerTest, RegisterBeyondMaxFails) {
    for (std::uint8_t i = 0U; i < kMaxServices; ++i) {
        mgr_.RegisterService(MakeDesc(
            static_cast<std::uint16_t>(0x0100U + i), 0x0001U, "svc"));
    }
    auto r = mgr_.RegisterService(MakeDesc(0x0200U, 0x0001U, "overflow"));
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kRegistryFull);
}

// --- OfferService / StopService ---

TEST_F(SoaServiceManagerTest, OfferAndStopServiceLifecycle) {
    mgr_.RegisterService(MakeDesc(0x0101U, 0x0001U, "BrakeService"));

    // Offer
    auto r = mgr_.OfferService(0x0101U, 0x0001U);
    EXPECT_TRUE(r.ok);

    auto found = mgr_.FindService(0x0101U, 0x0001U);
    ASSERT_TRUE(found.ok);
    EXPECT_EQ(found.value->state, ServiceState::kAvailable);

    // Stop
    r = mgr_.StopService(0x0101U, 0x0001U);
    EXPECT_TRUE(r.ok);
    // Second call completes kStopping → kDown (two-stage SOME/IP SD pattern)
    r = mgr_.StopService(0x0101U, 0x0001U);
    EXPECT_TRUE(r.ok);

    found = mgr_.FindService(0x0101U, 0x0001U);
    ASSERT_TRUE(found.ok);
    EXPECT_EQ(found.value->state, ServiceState::kDown);
}

TEST_F(SoaServiceManagerTest, OfferNonExistentServiceFails) {
    auto r = mgr_.OfferService(0xAAAAU, 0x0001U);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kServiceNotFound);
}

// --- Subscribe / PublishEvent / ProcessEvents ---

static std::uint8_t g_callbackCount = 0U;
static std::uint16_t g_lastEventId  = 0U;

static void TestHandler(SoaEvent const& ev) noexcept {
    ++g_callbackCount;
    g_lastEventId = ev.eventId;
}

TEST_F(SoaServiceManagerTest, SubscribeAndDispatch) {
    g_callbackCount = 0U;
    mgr_.RegisterService(MakeDesc(0x0101U, 0x0001U, "LidarService"));

    VoidResult r = mgr_.Subscribe(0x0101U, 0x0010U, TestHandler);
    EXPECT_TRUE(r.ok);

    SoaEvent ev = MakeEvent(0x0101U, 0x0010U, 4U);
    r = mgr_.PublishEvent(ev);
    EXPECT_TRUE(r.ok);

    mgr_.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 1U);
    EXPECT_EQ(g_lastEventId, 0x0010U);
}

TEST_F(SoaServiceManagerTest, NullHandlerSubscribeFails) {
    auto r = mgr_.Subscribe(0x0101U, 0x0010U, nullptr);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kNullPointer);
}

TEST_F(SoaServiceManagerTest, QueueFillAndOverflow) {
    mgr_.Subscribe(0x0101U, 0x0001U, TestHandler);
    for (std::uint8_t i = 0U; i < kMaxPendingEvents - 1U; ++i) {
        EXPECT_TRUE(mgr_.PublishEvent(MakeEvent(0x0101U, 0x0001U, 1U)).ok);
    }
    // One more should overflow
    auto r = mgr_.PublishEvent(MakeEvent(0x0101U, 0x0001U, 1U));
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kQueueFull);
}

TEST_F(SoaServiceManagerTest, EventWithNoMatchingSubscriberIsIgnored) {
    g_callbackCount = 0U;
    mgr_.Subscribe(0x0101U, 0x0010U, TestHandler);
    // Publish event for different service, no subscriber
    EXPECT_TRUE(mgr_.PublishEvent(MakeEvent(0x0202U, 0x0020U, 2U)).ok);
    mgr_.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 0U);
}

TEST_F(SoaServiceManagerTest, InstancesOfOneServiceAreIndependent) {
    ASSERT_TRUE(mgr_.RegisterService(MakeDesc(0x0101U, 0x0001U, "FrontLidar")).ok);
    EXPECT_FALSE(mgr_.FindService(0x0101U, 0x0002U).ok);
    ASSERT_TRUE(mgr_.RegisterService(MakeDesc(0x0101U, 0x0002U, "RearLidar")).ok);
    ASSERT_TRUE(mgr_.OfferService(0x0101U, 0x0002U).ok);
    EXPECT_EQ(mgr_.FindService(0x0101U, 0x0001U).value->state, ServiceState::kDown);
    EXPECT_EQ(mgr_.FindService(0x0101U, 0x0002U).value->state, ServiceState::kAvailable);
    EXPECT_STREQ(mgr_.FindService(0x0101U, 0x0002U).value->name, "RearLidar");
}

TEST_F(SoaServiceManagerTest, AnOfferDoesNotInterruptTheStop) {
    ASSERT_TRUE(mgr_.RegisterService(MakeDesc(0x0101U, 0x0001U, "BrakeService")).ok);
    ServiceDescriptor const* const service = mgr_.FindService(0x0101U, 0x0001U).value;
    ASSERT_TRUE(mgr_.OfferService(0x0101U, 0x0001U).ok);
    EXPECT_TRUE(mgr_.OfferService(0x0101U, 0x0001U).ok);
    EXPECT_EQ(service->state, ServiceState::kAvailable);
    ASSERT_TRUE(mgr_.StopService(0x0101U, 0x0001U).ok);
    EXPECT_EQ(service->state, ServiceState::kStopping);
    // The StopOffer has to go out first.
    EXPECT_TRUE(mgr_.OfferService(0x0101U, 0x0001U).ok);
    EXPECT_EQ(service->state, ServiceState::kStopping);
    ASSERT_TRUE(mgr_.StopService(0x0101U, 0x0001U).ok);
    EXPECT_EQ(service->state, ServiceState::kDown);
    // Stopping a service that is down changes nothing.
    EXPECT_TRUE(mgr_.StopService(0x0101U, 0x0001U).ok);
    EXPECT_EQ(service->state, ServiceState::kDown);
}

TEST_F(SoaServiceManagerTest, ARequestedServiceBecomesAvailableWithTheOffer) {
    ASSERT_TRUE(mgr_.RegisterService(MakeDesc(0x0101U, 0x0001U, "BrakeService")).ok);
    ServiceDescriptor const* const service = mgr_.FindService(0x0101U, 0x0001U).value;
    EXPECT_TRUE(mgr_.RequestService(0x0101U, 0x0001U).ok);
    EXPECT_EQ(service->state, ServiceState::kRequested);
    EXPECT_TRUE(mgr_.OfferService(0x0101U, 0x0001U).ok);
    EXPECT_EQ(service->state, ServiceState::kAvailable);
    // A second application changes nothing.
    EXPECT_TRUE(mgr_.RequestService(0x0101U, 0x0001U).ok);
    EXPECT_EQ(service->state, ServiceState::kAvailable);
}

TEST_F(SoaServiceManagerTest, ARequestCanBeWithdrawn) {
    ASSERT_TRUE(mgr_.RegisterService(MakeDesc(0x0101U, 0x0001U, "BrakeService")).ok);
    ASSERT_TRUE(mgr_.RequestService(0x0101U, 0x0001U).ok);
    EXPECT_TRUE(mgr_.StopService(0x0101U, 0x0001U).ok);
    EXPECT_EQ(mgr_.FindService(0x0101U, 0x0001U).value->state, ServiceState::kDown);
}

TEST_F(SoaServiceManagerTest, ASubscriberGetsOnlyItsOwnEvent) {
    g_callbackCount = 0U;
    ASSERT_TRUE(mgr_.Subscribe(0x0101U, 0x0010U, TestHandler).ok);
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0101U, 0x0011U, 1U)).ok); // same service
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0102U, 0x0010U, 1U)).ok); // same number
    mgr_.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 0U);
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0101U, 0x0010U, 1U)).ok);
    mgr_.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 1U);
}

TEST_F(SoaServiceManagerTest, ALostHandlerIsNotCalled) {
    g_callbackCount = 0U;
    ASSERT_TRUE(mgr_.Subscribe(0x0101U, 0x0010U, TestHandler).ok);
    ASSERT_TRUE(mgr_.Subscribe(0x0101U, 0x0010U, TestHandler).ok);
    (mgr_.*MemberOf(SubscriberTable{}))[0U].handler = nullptr;
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0101U, 0x0010U, 1U)).ok);
    mgr_.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 1U); // the second entry
}

TEST_F(SoaServiceManagerTest, SubscriberTableFull) {
    for (std::uint8_t i = 0U; i < kMaxSubscribers; ++i) {
        ASSERT_TRUE(mgr_.Subscribe(0x0101U, i, TestHandler).ok);
    }
    EXPECT_EQ(mgr_.Subscribe(0x0101U, 0x0100U, TestHandler).error, ErrorCode::kSubscriberFull);
}

static void OtherHandler(SoaEvent const& /*ev*/) noexcept {
    g_callbackCount = static_cast<std::uint8_t>(g_callbackCount + 10U);
}

TEST_F(SoaServiceManagerTest, ARemovedHandlerIsNotCalled) {
    g_callbackCount = 0U;
    ASSERT_TRUE(mgr_.Subscribe(0x0101U, 0x0010U, TestHandler).ok);
    ASSERT_TRUE(mgr_.Subscribe(0x0101U, 0x0010U, OtherHandler).ok);
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0101U, 0x0010U, 1U)).ok);
    EXPECT_TRUE(mgr_.Unsubscribe(0x0101U, 0x0010U, TestHandler).ok);
    mgr_.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 10U); // only the other one, also for an event from before
    EXPECT_EQ(mgr_.Unsubscribe(0x0101U, 0x0010U, TestHandler).error, ErrorCode::kServiceNotFound);
}

TEST_F(SoaServiceManagerTest, ASubscriptionIsRemovedByServiceEventAndHandler) {
    g_callbackCount = 0U;
    ASSERT_TRUE(mgr_.Subscribe(0x0101U, 0x0010U, TestHandler).ok);
    EXPECT_EQ(mgr_.Unsubscribe(0x0102U, 0x0010U, TestHandler).error, ErrorCode::kServiceNotFound);
    EXPECT_EQ(mgr_.Unsubscribe(0x0101U, 0x0011U, TestHandler).error, ErrorCode::kServiceNotFound);
    EXPECT_EQ(mgr_.Unsubscribe(0x0101U, 0x0010U, OtherHandler).error, ErrorCode::kServiceNotFound);
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0101U, 0x0010U, 1U)).ok);
    mgr_.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 1U);
}

TEST_F(SoaServiceManagerTest, ThePlaceOfARemovedSubscriberIsUsedAgain) {
    g_callbackCount = 0U;
    for (std::uint8_t i = 0U; i < kMaxSubscribers; ++i) {
        ASSERT_TRUE(mgr_.Subscribe(0x0101U, i, TestHandler).ok);
    }
    ASSERT_TRUE(mgr_.Unsubscribe(0x0101U, 3U, TestHandler).ok);
    // The dispatch may still be using the place. It frees it with its next call.
    EXPECT_EQ(mgr_.Subscribe(0x0202U, 0x0020U, OtherHandler).error, ErrorCode::kSubscriberFull);
    mgr_.ProcessEvents();
    EXPECT_TRUE(mgr_.Subscribe(0x0202U, 0x0020U, OtherHandler).ok);
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0101U, 3U, 1U)).ok);
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0202U, 0x0020U, 1U)).ok);
    mgr_.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 10U);
}

static SoaServiceManager* g_manager = nullptr;

static void RemoveItself(SoaEvent const& ev) noexcept {
    ++g_callbackCount;
    static_cast<void>(g_manager->Unsubscribe(ev.serviceId, ev.eventId, RemoveItself));
}

TEST_F(SoaServiceManagerTest, AHandlerCanRemoveItself) {
    g_callbackCount = 0U;
    g_manager       = &mgr_;
    ASSERT_TRUE(mgr_.Subscribe(0x0101U, 0x0010U, RemoveItself).ok);
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0101U, 0x0010U, 1U)).ok);
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0101U, 0x0010U, 1U)).ok);
    mgr_.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 1U);
}

static void PublishAgain(SoaEvent const& ev) noexcept {
    ++g_callbackCount;
    static_cast<void>(g_manager->PublishEvent(ev));
}

TEST_F(SoaServiceManagerTest, ACallEndsAlsoIfNewEventsKeepArriving) {
    g_callbackCount = 0U;
    g_manager       = &mgr_;
    ASSERT_TRUE(mgr_.Subscribe(0x0101U, 0x0010U, PublishAgain).ok);
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0101U, 0x0010U, 1U)).ok);
    ASSERT_TRUE(mgr_.PublishEvent(MakeEvent(0x0101U, 0x0010U, 1U)).ok);
    mgr_.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 2U); // the events that were waiting at the start
    mgr_.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 4U); // those that arrived during the first call
}

TEST_F(SoaServiceManagerTest, UnknownServiceIsReported) {
    EXPECT_EQ(mgr_.RequestService(0x0101U, 0x0001U).error, ErrorCode::kServiceNotFound);
    EXPECT_EQ(mgr_.StopService(0x0101U, 0x0001U).error, ErrorCode::kServiceNotFound);
    EXPECT_EQ(mgr_.FindService(0x0101U, 0x0001U).error, ErrorCode::kServiceNotFound);
}

TEST(SoaServiceManagerLifecycle, NothingWorksBeforeInit) {
    g_callbackCount = 0U;
    SoaServiceManager mgr;
    EXPECT_EQ(mgr.RegisterService(MakeDesc(1U, 1U, "x")).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(mgr.RequestService(1U, 1U).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(mgr.OfferService(1U, 1U).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(mgr.StopService(1U, 1U).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(mgr.Subscribe(1U, 1U, TestHandler).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(mgr.Unsubscribe(1U, 1U, TestHandler).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(mgr.PublishEvent(MakeEvent(1U, 1U, 1U)).error, ErrorCode::kNotInitialized);
    mgr.ProcessEvents();
    EXPECT_EQ(g_callbackCount, 0U);
}

// =============================================================================
// TEST SUITE 2: IamSecurityController
// =============================================================================

class IamSecurityControllerTest : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_TRUE(iam_.Init().ok);
        Role r1{};
        r1.roleId = 1U;
        std::strncpy(r1.name, "adas_controller", sizeof(r1.name) - 1U);
        ASSERT_TRUE(iam_.RegisterRole(r1).ok);

        PolicyEntry p{};
        p.principalId = 0xADA50001U;
        p.serviceId   = 0x0101U;
        p.methodId    = 0xFFFFU; // Wildcard
        p.roleId      = 1U;
        p.allowed     = AccessAction::kRead | AccessAction::kExecute;
        ASSERT_TRUE(iam_.AddPolicy(p).ok);
    }
    IamSecurityController iam_;
};

TEST_F(IamSecurityControllerTest, AuthoriseGranted) {
    auto r = iam_.Authorise(0xADA50001U, 0x0101U, 0x0010U, AccessAction::kRead);
    EXPECT_TRUE(r.ok);
}

TEST_F(IamSecurityControllerTest, AuthoriseDeniedWrongAction) {
    auto r = iam_.Authorise(0xADA50001U, 0x0101U, 0x0010U, AccessAction::kAdmin);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kUnauthorized);
}

TEST_F(IamSecurityControllerTest, AuthoriseDeniedUnknownPrincipal) {
    auto r = iam_.Authorise(0xDEADU, 0x0101U, 0x0010U, AccessAction::kRead);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kUnauthorized);
}

TEST_F(IamSecurityControllerTest, AuthoriseDeniedWrongService) {
    auto r = iam_.Authorise(0xADA50001U, 0x9999U, 0x0010U, AccessAction::kRead);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kUnauthorized);
}

TEST_F(IamSecurityControllerTest, AuditLogRecordsGrantAndDeny) {
    iam_.Authorise(0xADA50001U, 0x0101U, 0x0010U, AccessAction::kRead);    // granted
    iam_.Authorise(0xDEADU,     0x0101U, 0x0010U, AccessAction::kRead);    // denied

    std::array<AuditEntry, 8U> buf{};
    std::uint8_t const n = iam_.DrainAuditLog(buf.data(), 8U);
    EXPECT_EQ(n, 2U);
    EXPECT_EQ(buf[0].result, AuditResult::kGranted);
    EXPECT_EQ(buf[1].result, AuditResult::kDenied);
}

TEST_F(IamSecurityControllerTest, ANullAuditBufferTakesNoEntry) {
    iam_.Authorise(0xADA50001U, 0x0101U, 0x0010U, AccessAction::kRead);
    EXPECT_EQ(iam_.DrainAuditLog(nullptr, 8U), 0U);

    std::array<AuditEntry, 8U> buf{};
    EXPECT_EQ(iam_.DrainAuditLog(buf.data(), 8U), 1U);
}

TEST_F(IamSecurityControllerTest, SpecificMethodIdMatch) {
    PolicyEntry p{};
    p.principalId = 0xADA50002U;
    p.serviceId   = 0x0202U;
    p.methodId    = 0x0030U; // Specific method, not wildcard
    p.roleId      = 1U;
    p.allowed     = AccessAction::kWrite;
    ASSERT_TRUE(iam_.AddPolicy(p).ok);

    // Right method: granted
    EXPECT_TRUE(iam_.Authorise(0xADA50002U, 0x0202U, 0x0030U,
                                AccessAction::kWrite).ok);
    // Wrong method: denied
    EXPECT_FALSE(iam_.Authorise(0xADA50002U, 0x0202U, 0x0099U,
                                 AccessAction::kWrite).ok);
}

TEST_F(IamSecurityControllerTest, EveryRequestedActionMustBeGranted) {
    PolicyEntry p{};
    p.principalId = 0xADA50003U;
    p.serviceId   = 0x0303U;
    p.allowed     = AccessAction::kRead;
    ASSERT_TRUE(iam_.AddPolicy(p).ok);
    auto const ask = [&](AccessAction a) {
        return iam_.Authorise(0xADA50003U, 0x0303U, 0x0001U, a).ok;
    };
    EXPECT_TRUE(ask(AccessAction::kRead));
    EXPECT_FALSE(ask(AccessAction::kRead | AccessAction::kWrite));
    EXPECT_FALSE(ask(AccessAction::kAll));
    EXPECT_FALSE(ask(AccessAction::kNone));
}

TEST_F(IamSecurityControllerTest, FloodDoesNotEraseTheAuditLog) {
    // The first denied request comes from the attacker's first attempt.
    EXPECT_FALSE(iam_.Authorise(0xBAD00001U, 0x0101U, 1U, AccessAction::kRead).ok);
    for (std::uint32_t i = 0U; i < 500U; ++i) {
        EXPECT_FALSE(iam_.Authorise(0xBAD00002U, 0x0101U, 1U, AccessAction::kRead).ok);
    }
    std::array<AuditEntry, 200U> out{};
    std::uint8_t const n = iam_.DrainAuditLog(out.data(), 200U);
    EXPECT_EQ(n, kMaxAuditLogEntries - 1U);
    EXPECT_EQ(out[0U].principalId, 0xBAD00001U);
    EXPECT_EQ(iam_.LostAuditEntries(), 501U - n);
    // Room again after the log was read
    EXPECT_FALSE(iam_.Authorise(0xBAD00003U, 0x0101U, 1U, AccessAction::kRead).ok);
    EXPECT_EQ(iam_.DrainAuditLog(out.data(), 200U), 1U);
}

TEST_F(IamSecurityControllerTest, DoubleInitFails) {
    EXPECT_FALSE(iam_.Init().ok);
}

TEST_F(IamSecurityControllerTest, RolesAreUniqueAndLimited) {
    Role role{}; // number 1 is taken by the fixture
    role.roleId = 1U;
    EXPECT_EQ(iam_.RegisterRole(role).error, ErrorCode::kAlreadyRegistered);
    for (std::uint8_t i = 2U; i <= kMaxRoles; ++i) {
        role.roleId = i;
        ASSERT_TRUE(iam_.RegisterRole(role).ok);
    }
    role.roleId = 200U;
    EXPECT_EQ(iam_.RegisterRole(role).error, ErrorCode::kRegistryFull);
}

TEST_F(IamSecurityControllerTest, PolicyTableFull) {
    PolicyEntry p{};
    for (std::uint8_t i = 1U; i < kMaxPolicies; ++i) {
        p.principalId = i;
        ASSERT_TRUE(iam_.AddPolicy(p).ok);
    }
    EXPECT_EQ(iam_.AddPolicy(p).error, ErrorCode::kRegistryFull);
}

TEST_F(IamSecurityControllerTest, TheAuditLogCanBeReadInParts) {
    for (std::uint32_t i = 0U; i < 3U; ++i) {
        (void)iam_.Authorise(0xBAD00000U + i, 0x0101U, 1U, AccessAction::kRead);
    }
    std::array<AuditEntry, 3U> out{};
    EXPECT_EQ(iam_.DrainAuditLog(out.data(), 2U), 2U);
    EXPECT_EQ(out[1U].principalId, 0xBAD00001U);
    EXPECT_EQ(out[2U].principalId, 0U); // untouched
    EXPECT_EQ(iam_.DrainAuditLog(out.data(), 2U), 1U);
    EXPECT_EQ(out[0U].principalId, 0xBAD00002U);
}

TEST_F(IamSecurityControllerTest, TheCountOfLostEntriesDoesNotWrap) {
    (iam_.*MemberOf(LostAuditEntriesCount{})).store(0xFFFFFFFEU);
    for (std::uint32_t i = 0U; i < (kMaxAuditLogEntries + 5U); ++i) {
        (void)iam_.Authorise(0xBAD00001U, 0x0101U, 1U, AccessAction::kRead);
    }
    EXPECT_EQ(iam_.LostAuditEntries(), 0xFFFFFFFFU);
}

TEST_F(IamSecurityControllerTest, AccessIsDecidedAndLoggedWithoutAClock) {
    ManualClock clock;
    std::array<AuditEntry, 2U> out{};
    EXPECT_TRUE(iam_.Authorise(0xADA50001U, 0x0101U, 1U, AccessAction::kRead).ok);
    clock.SetFailing(true);
    EXPECT_FALSE(iam_.Authorise(0xBAD00001U, 0x0101U, 1U, AccessAction::kRead).ok);
    ASSERT_EQ(iam_.DrainAuditLog(out.data(), 2U), 2U);
    EXPECT_EQ(out[0U].timestampNs, 3600000000000ULL);
    EXPECT_EQ(out[1U].timestampNs, 0U);
    EXPECT_EQ(out[1U].result, AuditResult::kDenied);
}

TEST(IamSecurityControllerLifecycle, NothingIsGrantedBeforeInit) {
    IamSecurityController iam;
    EXPECT_EQ(iam.RegisterRole(Role{}).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(iam.AddPolicy(PolicyEntry{}).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(iam.Authorise(1U, 1U, 1U, AccessAction::kRead).error, ErrorCode::kNotInitialized);
}

// =============================================================================
// TEST SUITE 3: IpcBridge, E2E Profile 5 & Ring Buffer
// =============================================================================

class IpcBridgeTest : public ::testing::Test {
protected:
    void SetUp() override {
        g_sram.fill(0U);
        bridge_ = new (bridgeBuf_) IpcBridge(SramPtr());
        ASSERT_TRUE(bridge_->Init().ok);
    }
    void TearDown() override {
        bridge_->~IpcBridge();
    }

    // Placement-new to avoid re-assignment of const member ring_
    alignas(IpcBridge) std::uint8_t bridgeBuf_[sizeof(IpcBridge)]{};
    IpcBridge* bridge_{ nullptr };
};

TEST_F(IpcBridgeTest, InitSetsMagic) {
    EXPECT_EQ(SramPtr()->magic, kIpcMagic);
    EXPECT_EQ(SramPtr()->head, 0U);
    EXPECT_EQ(SramPtr()->tail, 0U);
}

TEST_F(IpcBridgeTest, SendSingleEvent) {
    SoaEvent ev = MakeEvent(0x0101U, 0x0010U, 8U);
    EXPECT_TRUE(bridge_->Send(ev).ok);
    EXPECT_EQ(SramPtr()->head, 1U);
}

TEST_F(IpcBridgeTest, SendAdvancesHeadCorrectly) {
    for (std::uint32_t i = 0U; i < 5U; ++i) {
        EXPECT_TRUE(bridge_->Send(MakeEvent(0x0101U, 0x0010U, 4U)).ok);
    }
    EXPECT_EQ(SramPtr()->head, 5U);
}

TEST_F(IpcBridgeTest, RingBufferFull) {
    // Fill all slots (kIpcRingSlots - 1 usable due to SPSC full-detection)
    for (std::uint32_t i = 0U; i < kIpcRingSlots - 1U; ++i) {
        EXPECT_TRUE(bridge_->Send(MakeEvent(0x0101U, 0x0001U, 1U)).ok)
            << "Failed at slot " << i;
    }
    auto r = bridge_->Send(MakeEvent(0x0101U, 0x0001U, 1U));
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kIpcBufferFull);
}

TEST_F(IpcBridgeTest, PayloadTooLargeFails) {
    SoaEvent ev{};
    ev.serviceId  = 0x0101U;
    ev.payloadLen = static_cast<std::uint8_t>(kIpcPayloadBytes + 1U);
    auto r = bridge_->Send(ev);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kInvalidArgument);
}

TEST_F(IpcBridgeTest, E2eSequenceCounterIncrements) {
    EXPECT_TRUE(bridge_->Send(MakeEvent(0x0101U, 0x0001U, 4U)).ok);
    EXPECT_TRUE(bridge_->Send(MakeEvent(0x0101U, 0x0001U, 4U)).ok);
    EXPECT_EQ(SramPtr()->slots[0U].e2eHeader.counter, 0U);
    EXPECT_EQ(SramPtr()->slots[1U].e2eHeader.counter, 1U);
}

TEST_F(IpcBridgeTest, VerifyE2ePassesOnValidSlot) {
    EXPECT_TRUE(bridge_->Send(MakeEvent(0x0101U, 0x0001U, 8U)).ok);
    IpcSlot const& slot = SramPtr()->slots[0U];
    EXPECT_TRUE(IpcBridge::VerifyE2e(slot, 0U).ok);
}

TEST_F(IpcBridgeTest, VerifyE2eFailsOnCrcCorruption) {
    EXPECT_TRUE(bridge_->Send(MakeEvent(0x0101U, 0x0001U, 8U)).ok);
    IpcSlot& slot = SramPtr()->slots[0U];
    slot.e2eHeader.crc ^= 0xFFFFU; // Corrupt CRC
    auto r = IpcBridge::VerifyE2e(slot, 0U);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kChecksumMismatch);
}

TEST_F(IpcBridgeTest, VerifyE2eFailsOnWrongCounter) {
    EXPECT_TRUE(bridge_->Send(MakeEvent(0x0101U, 0x0001U, 8U)).ok);
    IpcSlot const& slot = SramPtr()->slots[0U];
    auto r = IpcBridge::VerifyE2e(slot, 99U); // Wrong expected counter
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kSequenceError);
}

TEST_F(IpcBridgeTest, PayloadDataIntegrity) {
    SoaEvent ev = MakeEvent(0x0101U, 0x0010U, 10U);
    EXPECT_TRUE(bridge_->Send(ev).ok);
    IpcSlot const& slot = SramPtr()->slots[0U];
    EXPECT_EQ(slot.serviceId,  0x0101U);
    EXPECT_EQ(slot.eventId,    0x0010U);
    EXPECT_EQ(slot.payloadLen, 10U);
    EXPECT_EQ(slot.payload[0], 1U);
    EXPECT_EQ(slot.payload[9], 10U);
}

TEST_F(IpcBridgeTest, NullRingPtrFails) {
    alignas(IpcBridge) std::uint8_t buf[sizeof(IpcBridge)]{};
    IpcBridge* b = new (buf) IpcBridge(nullptr);
    EXPECT_FALSE(b->Init().ok);
    b->~IpcBridge();
}

TEST_F(IpcBridgeTest, CounterWrapsFrom255To0) {
    std::uint8_t expected = 0U;
    for (std::uint32_t i = 0U; i < 600U; ++i) {
        std::uint32_t const at = SramPtr()->head;
        ASSERT_TRUE(bridge_->Send(MakeEvent(0x0101U, 0x0001U, 4U)).ok);
        ASSERT_TRUE(IpcBridge::VerifyE2e(SramPtr()->slots[at], expected).ok) << i;
        expected = static_cast<std::uint8_t>(expected + 1U);
        SramPtr()->tail = SramPtr()->head;  // consumed
    }
}

TEST_F(IpcBridgeTest, EveryBitOfTheSlotIsProtected) {
    EXPECT_TRUE(bridge_->Send(MakeEvent(0x0101U, 0x0001U, 8U)).ok);
    IpcSlot slot = SramPtr()->slots[0U];
    auto* const bytes = reinterpret_cast<std::uint8_t*>(&slot);
    for (std::size_t i = 0U; i < sizeof(slot) * 8U; ++i) {
        std::uint8_t const bit = static_cast<std::uint8_t>(1U << (i % 8U));
        bytes[i / 8U] = static_cast<std::uint8_t>(bytes[i / 8U] ^ bit);
        EXPECT_FALSE(IpcBridge::VerifyE2e(slot, 0U).ok) << "bit " << i;
        bytes[i / 8U] = static_cast<std::uint8_t>(bytes[i / 8U] ^ bit);
    }
    EXPECT_TRUE(IpcBridge::VerifyE2e(slot, 0U).ok);
}

TEST_F(IpcBridgeTest, DamagedControlBlockIsNotUsedAsIndex) {
    std::array<std::uint8_t, sizeof(IpcRingBuffer)> before{};
    auto const refused = [&]() {
        std::memcpy(before.data(), SramPtr(), before.size());
        bool const err = bridge_->Send(MakeEvent(0x0101U, 1U, 4U)).error ==
                         ErrorCode::kE2eViolation;
        return err && (std::memcmp(before.data(), SramPtr(), before.size()) == 0);
    };
    SramPtr()->head = 0x00100000U;
    EXPECT_TRUE(refused());
    SramPtr()->head = 5U;
    EXPECT_TRUE(refused());
    SramPtr()->head = 0U;
    SramPtr()->tail = kIpcRingSlots;
    EXPECT_TRUE(refused());
    SramPtr()->tail = 0U;
    SramPtr()->magic = 0U;
    EXPECT_TRUE(refused());
    SramPtr()->magic = kIpcMagic;
    EXPECT_TRUE(bridge_->Send(MakeEvent(0x0101U, 1U, 4U)).ok);
}

TEST_F(IpcBridgeTest, SecondInitKeepsTheQueue) {
    ASSERT_TRUE(bridge_->Send(MakeEvent(0x0101U, 0x0001U, 1U)).ok);
    EXPECT_EQ(bridge_->Init().error, ErrorCode::kAlreadyRegistered);
    EXPECT_EQ(SramPtr()->head, 1U);
    EXPECT_EQ(SramPtr()->slots[0U].serviceId, 0x0101U);
}

TEST(IpcBridgeLifecycle, NothingIsSentBeforeInit) {
    g_sram.fill(0U);
    IpcBridge bridge{ SramPtr() };
    EXPECT_EQ(bridge.Send(MakeEvent(1U, 1U, 1U)).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(SramPtr()->head, 0U);
}

// CRC-16 of AUTOSAR SWS_CRCLibrary (Crc_CalculateCRC16)
TEST(IpcBridgeCrcTest, Crc16CheckValue) {
    std::array<std::uint8_t, 9U> const data{{ 0x31U, 0x32U, 0x33U, 0x34U, 0x35U,
                                               0x36U, 0x37U, 0x38U, 0x39U }};
    EXPECT_EQ(IpcBridge::ComputeCrc16(data.data(), data.size()), 0x29B1U);
    // In two blocks
    std::uint16_t const part = IpcBridge::ComputeCrc16(data.data(), 4U);
    EXPECT_EQ(IpcBridge::ComputeCrc16(&data[4U], 5U, part), 0x29B1U);
    EXPECT_EQ(IpcBridge::ComputeCrc16(nullptr, 9U), 0xFFFFU);
}

// Example of PRS_E2EProtocol, Profile 5: Data ID 0x1234, 8 bytes, all data 0,
// counter 0, offset 0. The element starts with the bytes 1C CA 00.
TEST(IpcBridgeCrcTest, Profile5ExampleOfTheSpecification) {
    std::array<std::uint8_t, 8U> const element{};
    std::uint16_t const crc =
        IpcBridge::ComputeProfile5Crc(element.data(), element.size(), 0x1234U);
    EXPECT_EQ(crc & 0xFFU, 0x1CU);
    EXPECT_EQ(crc >> 8U,   0xCAU);
    // A message of another channel has another Data ID and is rejected.
    EXPECT_NE(IpcBridge::ComputeProfile5Crc(element.data(), element.size(), 0x1235U), crc);
}

TEST(IpcBridgeCrcTest, Profile5WithoutDataCoversOnlyTheDataId) {
    std::array<std::uint8_t, 2U> const id{{ 0x34U, 0x12U }};
    std::uint16_t const expected = IpcBridge::ComputeCrc16(id.data(), id.size());
    std::array<std::uint8_t, 3U> const element{{ 0xAAU, 0xBBU, 0xCCU }};
    EXPECT_EQ(IpcBridge::ComputeProfile5Crc(nullptr, 8U, 0x1234U), expected);
    // The first two bytes are the place of the CRC itself.
    for (std::size_t length = 0U; length <= 2U; ++length) {
        EXPECT_EQ(IpcBridge::ComputeProfile5Crc(element.data(), length, 0x1234U), expected);
    }
    EXPECT_NE(IpcBridge::ComputeProfile5Crc(element.data(), 3U, 0x1234U), expected);
}

// =============================================================================
// TEST SUITE 4: RateLimiter
// =============================================================================

class RateLimiterTest : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_TRUE(rl_.Init().ok);
    }
    RateLimiter rl_;
};

TEST_F(RateLimiterTest, AdmitNewSourceSucceeds) {
    EXPECT_TRUE(rl_.Admit(0x00010001U).ok);
}

TEST_F(RateLimiterTest, BurstCapacityExhausted) {
    std::uint32_t const src = 0xBBBBU;
    // Exhaust all tokens
    for (std::int32_t i = 0; i < kBurstCapacity; ++i) {
        EXPECT_TRUE(rl_.Admit(src).ok) << "Failed at token " << i;
    }
    // Next should be dropped
    auto r = rl_.Admit(src);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kQueueFull);
}

TEST_F(RateLimiterTest, RefillRestoresTokens) {
    std::uint32_t const src = 0xCCCCU;
    for (std::int32_t i = 0; i < kBurstCapacity; ++i) { rl_.Admit(src); }
    EXPECT_FALSE(rl_.Admit(src).ok);

    usleep(2000U);  // 2 ms at 5 tokens per ms
    rl_.RefillAll();
    EXPECT_TRUE(rl_.Admit(src).ok);
}

TEST_F(RateLimiterTest, DropCountAccumulates) {
    std::uint32_t const src = 0xDDDDU;
    for (std::int32_t i = 0; i < kBurstCapacity; ++i) { rl_.Admit(src); }
    rl_.Admit(src); // drop 1
    rl_.Admit(src); // drop 2

    RateLimiterStats stats{};
    ASSERT_TRUE(rl_.GetStats(src, stats));
    EXPECT_EQ(stats.dropCount, 2U);
    EXPECT_EQ(stats.passCount, static_cast<std::uint32_t>(kBurstCapacity));
}

TEST_F(RateLimiterTest, TableFullDeniesNewSources) {
    for (std::uint8_t i = 0U; i < kMaxTrackedSources; ++i) {
        EXPECT_TRUE(rl_.Admit(static_cast<std::uint32_t>(0x1000U + i)).ok);
    }
    // New source beyond capacity
    auto r = rl_.Admit(0xDEADU);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kRegistryFull);
}

TEST_F(RateLimiterTest, GetStatsReturnsFalseForUnknownSource) {
    RateLimiterStats stats{};
    EXPECT_FALSE(rl_.GetStats(0xFFFFU, stats));
}

TEST(RateLimiterTime, OnlyASourceIdleForLongerThanTheLimitIsEvicted) {
    ManualClock clock;
    RateLimiter rl;
    ASSERT_TRUE(rl.Init().ok);
    ASSERT_TRUE(rl.Admit(0x1111U).ok);
    clock.Advance(1);
    ASSERT_TRUE(rl.Admit(0x2222U).ok);
    clock.Advance(static_cast<std::int64_t>(kSourceEvictAfterMs) - 1);
    rl.EvictIdle();
    EXPECT_EQ(rl.ActiveSourceCount(), 2U); // the first one is idle for exactly the limit
    clock.Advance(1);
    rl.EvictIdle();
    RateLimiterStats stats{};
    EXPECT_FALSE(rl.GetStats(0x1111U, stats));
    EXPECT_TRUE(rl.GetStats(0x2222U, stats));
    EXPECT_EQ(rl.ActiveSourceCount(), 1U);
}

TEST(RateLimiterTime, AnEvictedSourceThatReturnsIsTrackedAgainWithAFullBucket) {
    ManualClock clock;
    RateLimiter rl;
    ASSERT_TRUE(rl.Init().ok);
    for (std::int32_t i = 0; i < kBurstCapacity; ++i) {
        ASSERT_TRUE(rl.Admit(0x1111U).ok);
    }
    clock.Advance(static_cast<std::int64_t>(kSourceEvictAfterMs) + 1);
    rl.EvictIdle();
    ASSERT_EQ(rl.ActiveSourceCount(), 0U);
    EXPECT_TRUE(rl.Admit(0x1111U).ok);
    RateLimiterStats stats{};
    ASSERT_TRUE(rl.GetStats(0x1111U, stats));
    EXPECT_EQ(stats.tokens, kBurstCapacity - 1);
    EXPECT_EQ(stats.passCount, 1U);
}

TEST(RateLimiterTime, AFullTableHasRoomAgainAfterTheEviction) {
    ManualClock clock;
    RateLimiter rl;
    ASSERT_TRUE(rl.Init().ok);
    for (std::uint32_t i = 0U; i < kMaxTrackedSources; ++i) {
        ASSERT_TRUE(rl.Admit(0x1000U + i).ok);
    }
    EXPECT_EQ(rl.Admit(0x2000U).error, ErrorCode::kRegistryFull);
    clock.Advance(static_cast<std::int64_t>(kSourceEvictAfterMs) + 1);
    rl.EvictIdle();
    EXPECT_EQ(rl.ActiveSourceCount(), 0U);
    EXPECT_TRUE(rl.Admit(0x2000U).ok);
}

TEST(RateLimiterTime, TokensReturnWithTheTimeUpToTheCapacity) {
    ManualClock clock;
    RateLimiter rl;
    RateLimiterStats stats{};
    ASSERT_TRUE(rl.Init().ok);
    for (std::int32_t i = 0; i < kBurstCapacity; ++i) {
        ASSERT_TRUE(rl.Admit(0x1111U).ok);
    }
    auto const tokensAfter = [&](std::int64_t ms) {
        clock.Advance(ms);
        rl.RefillAll();
        EXPECT_TRUE(rl.GetStats(0x1111U, stats));
        return stats.tokens;
    };
    EXPECT_EQ(tokensAfter(0), 0);
    EXPECT_EQ(tokensAfter(1), kRefillRatePerMs);
    EXPECT_EQ(tokensAfter(2), 3 * kRefillRatePerMs);
    EXPECT_EQ(tokensAfter(2), kBurstCapacity);
    // So long that the product of time and rate does not fit into 32 bits
    ASSERT_TRUE(rl.Admit(0x1111U).ok);
    EXPECT_EQ(tokensAfter(600000000), kBurstCapacity);
}

TEST(RateLimiterTime, AClockSetBackNeitherEvictsNorRefills) {
    ManualClock clock;
    RateLimiter rl;
    RateLimiterStats stats{};
    ASSERT_TRUE(rl.Init().ok);
    ASSERT_TRUE(rl.Admit(0x1111U).ok);
    clock.Advance(-1000);
    rl.EvictIdle();
    rl.RefillAll();
    ASSERT_TRUE(rl.GetStats(0x1111U, stats));
    EXPECT_EQ(stats.tokens, kBurstCapacity - 1);
}

TEST(RateLimiterTime, AFailingClockGivesNoNewTokens) {
    ManualClock clock;
    RateLimiter rl;
    ASSERT_TRUE(rl.Init().ok);
    for (std::int32_t i = 0; i < kBurstCapacity; ++i) {
        ASSERT_TRUE(rl.Admit(0x1111U).ok);
    }
    clock.SetFailing(true);
    rl.RefillAll();
    EXPECT_EQ(rl.Admit(0x1111U).error, ErrorCode::kQueueFull);
}

TEST_F(RateLimiterTest, StatisticsBelongToTheSource) {
    RateLimiterStats stats{};
    ASSERT_TRUE(rl_.Admit(0x1111U).ok);
    EXPECT_FALSE(rl_.GetStats(0x2222U, stats));
    ASSERT_TRUE(rl_.Admit(0x2222U).ok);
    ASSERT_TRUE(rl_.Admit(0x2222U).ok);
    ASSERT_TRUE(rl_.GetStats(0x2222U, stats));
    EXPECT_EQ(stats.sourceId, 0x2222U);
    EXPECT_EQ(stats.passCount, 2U);
    ASSERT_TRUE(rl_.GetStats(0x1111U, stats));
    EXPECT_EQ(stats.passCount, 1U);
}

TEST(RateLimiterLifecycle, NothingIsAdmittedBeforeInit) {
    RateLimiter rl;
    EXPECT_EQ(rl.Admit(1U).error, ErrorCode::kNotInitialized);
    rl.RefillAll();
    rl.EvictIdle();
    EXPECT_EQ(rl.ActiveSourceCount(), 0U);
}

TEST_F(RateLimiterTest, DoubleInitFails) {
    EXPECT_FALSE(rl_.Init().ok);
}

// =============================================================================
// TEST SUITE 5: DdsQosEnforcer
// =============================================================================

class DdsQosEnforcerTest : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_TRUE(qos_.Init().ok);
        DdsQosProfile p{};
        p.topicId        = 0xABCDU;
        p.reliability    = ReliabilityKind::kReliable;
        p.deadlineMs     = 50U;
        p.latencyBudgetMs= 1U;
        p.durability     = DurabilityKind::kTransientLocal;
        p.history        = HistoryKind::kKeepLast;
        p.historyDepth   = 4U;
        std::strncpy(p.topicName, "LidarScan", sizeof(p.topicName) - 1U);
        ASSERT_TRUE(qos_.RegisterProfile(p).ok);
    }
    DdsQosEnforcer qos_;
};

TEST_F(DdsQosEnforcerTest, ValidSamplePasses) {
    EXPECT_TRUE(qos_.ValidateSample(0xABCDU, 64U).ok);
}

TEST_F(DdsQosEnforcerTest, ZeroLengthSampleFails) {
    auto r = qos_.ValidateSample(0xABCDU, 0U);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kInvalidArgument);
}

TEST_F(DdsQosEnforcerTest, OversizeSampleFails) {
    auto r = qos_.ValidateSample(0xABCDU,
        static_cast<std::uint16_t>(kMaxPayloadBytes + 1U));
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kInvalidArgument);
}

TEST_F(DdsQosEnforcerTest, UnknownTopicFails) {
    auto r = qos_.ValidateSample(0x9999U, 64U);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kServiceNotFound);
}

TEST_F(DdsQosEnforcerTest, GetProfileReturnsRegistered) {
    auto r = qos_.GetProfile(0xABCDU);
    ASSERT_TRUE(r.ok);
    EXPECT_EQ(r.value->deadlineMs, 50U);
    EXPECT_EQ(r.value->reliability, ReliabilityKind::kReliable);
}

TEST_F(DdsQosEnforcerTest, GetProfileUnknownFails) {
    EXPECT_FALSE(qos_.GetProfile(0x1111U).ok);
}

TEST_F(DdsQosEnforcerTest, CheckDeadlinesPassImmediately) {
    // Freshly registered: last sample was just now
    qos_.ValidateSample(0xABCDU, 32U);
    std::uint32_t topicId = kInvalidTopicId;
    EXPECT_TRUE(qos_.CheckDeadlines(topicId).ok);
}

TEST_F(DdsQosEnforcerTest, DuplicateProfileFails) {
    DdsQosProfile p{};
    p.topicId = 0xABCDU; // Already registered
    EXPECT_FALSE(qos_.RegisterProfile(p).ok);
}

TEST_F(DdsQosEnforcerTest, SilentTopicDoesNotHideOthers) {
    DdsQosProfile p{};
    p.deadlineMs = 1U;
    p.topicId = 0x7001U;
    ASSERT_TRUE(qos_.RegisterProfile(p).ok);
    p.topicId = 0x7002U;
    ASSERT_TRUE(qos_.RegisterProfile(p).ok);
    usleep(5000U);
    std::uint32_t violated = 0U;
    EXPECT_FALSE(qos_.CheckDeadlines(violated).ok);
    EXPECT_FALSE(qos_.CheckDeadlines(violated).ok);
    EXPECT_EQ(qos_.GetViolationCount(0x7001U).value, 2U);
    EXPECT_EQ(qos_.GetViolationCount(0x7002U).value, 2U);
}

static DdsQosProfile MakeProfile(std::uint32_t topicId, std::uint32_t deadlineMs) noexcept {
    DdsQosProfile p{};
    p.topicId    = topicId;
    p.deadlineMs = deadlineMs;
    return p;
}

TEST(DdsQosTime, ADeadlineIsMissedOnlyAfterItsTime) {
    ManualClock clock;
    DdsQosEnforcer qos;
    std::uint32_t late = 0U;
    ASSERT_TRUE(qos.Init().ok);
    ASSERT_TRUE(qos.RegisterProfile(MakeProfile(0x7001U, 50U)).ok);
    clock.Advance(50);
    EXPECT_TRUE(qos.CheckDeadlines(late).ok);
    EXPECT_EQ(late, kInvalidTopicId);
    clock.Advance(1);
    EXPECT_EQ(qos.CheckDeadlines(late).error, ErrorCode::kTimeout);
    EXPECT_EQ(late, 0x7001U);
    ASSERT_TRUE(qos.ValidateSample(0x7001U, 8U).ok);
    EXPECT_TRUE(qos.CheckDeadlines(late).ok);
    EXPECT_EQ(qos.GetViolationCount(0x7001U).value, 1U);
}

TEST(DdsQosTime, ATopicWithoutADeadlineIsNeverLate) {
    ManualClock clock;
    DdsQosEnforcer qos;
    std::uint32_t late = 0U;
    ASSERT_TRUE(qos.Init().ok);
    ASSERT_TRUE(qos.RegisterProfile(MakeProfile(0x7001U, kDeadlineInfiniteMs)).ok);
    clock.Advance(static_cast<std::int64_t>(kDeadlineInfiniteMs) + 1000);
    EXPECT_TRUE(qos.CheckDeadlines(late).ok);
    EXPECT_EQ(qos.GetViolationCount(0x7001U).value, 0U);
}

TEST(DdsQosTime, AClockSetBackIsNoMissedDeadline) {
    ManualClock clock;
    DdsQosEnforcer qos;
    std::uint32_t late = 0U;
    ASSERT_TRUE(qos.Init().ok);
    ASSERT_TRUE(qos.RegisterProfile(MakeProfile(0x7001U, 50U)).ok);
    clock.Advance(-1000);
    EXPECT_TRUE(qos.CheckDeadlines(late).ok);
    EXPECT_EQ(qos.GetViolationCount(0x7001U).value, 0U);
}

TEST(DdsQosTime, WithoutAClockNoDeadlineIsReportedAsMet) {
    ManualClock clock;
    DdsQosEnforcer qos;
    std::uint32_t late = 0U;
    ASSERT_TRUE(qos.Init().ok);
    ASSERT_TRUE(qos.RegisterProfile(MakeProfile(0x7001U, 50U)).ok);
    EXPECT_TRUE(qos.CheckDeadlines(late).ok);

    // The topic is on time, but nobody can tell. No topic is blamed.
    clock.SetFailing(true);
    late = 0x7001U;
    EXPECT_EQ(qos.CheckDeadlines(late).error, ErrorCode::kTimeout);
    EXPECT_EQ(late, kInvalidTopicId);
    EXPECT_EQ(qos.GetViolationCount(0x7001U).value, 0U);

    // The clock is back: the topic is still on time, and late when its time is over.
    clock.SetFailing(false);
    EXPECT_TRUE(qos.CheckDeadlines(late).ok);
    clock.Advance(51);
    EXPECT_EQ(qos.CheckDeadlines(late).error, ErrorCode::kTimeout);
    EXPECT_EQ(late, 0x7001U);
    EXPECT_EQ(qos.GetViolationCount(0x7001U).value, 1U);
}

TEST(DdsQosTime, ASampleWithoutAClockDoesNotHideALateTopic) {
    ManualClock clock;
    DdsQosEnforcer qos;
    std::uint32_t late = 0U;
    ASSERT_TRUE(qos.Init().ok);
    ASSERT_TRUE(qos.RegisterProfile(MakeProfile(0x7001U, 50U)).ok);
    clock.SetFailing(true);
    ASSERT_TRUE(qos.ValidateSample(0x7001U, 8U).ok); // recorded with time 0
    clock.SetFailing(false);
    EXPECT_EQ(qos.CheckDeadlines(late).error, ErrorCode::kTimeout);
    EXPECT_EQ(late, 0x7001U);
    ASSERT_TRUE(qos.ValidateSample(0x7001U, 8U).ok);
    EXPECT_TRUE(qos.CheckDeadlines(late).ok);
}

TEST(DdsQosTime, AnInactiveEntryIsNotSupervised) {
    ManualClock clock;
    DdsQosEnforcer qos;
    std::uint32_t late = 0U;
    ASSERT_TRUE(qos.Init().ok);
    ASSERT_TRUE(qos.RegisterProfile(MakeProfile(0x7001U, 50U)).ok);
    ASSERT_TRUE(qos.RegisterProfile(MakeProfile(0x7002U, 50U)).ok);
    // Registered topics are always active: there is no function that removes one.
    (qos.*MemberOf(DeadlineTable{}))[1U].active = false;
    clock.Advance(51);
    // A sample of the inactive topic does not count as a sample of another one.
    EXPECT_TRUE(qos.ValidateSample(0x7002U, 8U).ok);
    EXPECT_FALSE(qos.CheckDeadlines(late).ok);
    EXPECT_EQ(late, 0x7001U);
    EXPECT_EQ(qos.GetViolationCount(0x7001U).value, 1U);
    EXPECT_FALSE(qos.GetViolationCount(0x7002U).ok);

    // The other topic is on time: the inactive one is not reported.
    ASSERT_TRUE(qos.ValidateSample(0x7001U, 8U).ok);
    EXPECT_TRUE(qos.CheckDeadlines(late).ok);
}

TEST(DdsQosTime, OfSeveralLateTopicsTheFirstRegisteredOneIsNamed) {
    ManualClock clock;
    DdsQosEnforcer qos;
    std::uint32_t late = 0U;
    ASSERT_TRUE(qos.Init().ok);
    ASSERT_TRUE(qos.RegisterProfile(MakeProfile(0x7003U, 50U)).ok);
    ASSERT_TRUE(qos.RegisterProfile(MakeProfile(0x7001U, 50U)).ok);
    ASSERT_TRUE(qos.RegisterProfile(MakeProfile(0x7002U, 50U)).ok);
    clock.Advance(51);
    EXPECT_EQ(qos.CheckDeadlines(late).error, ErrorCode::kTimeout);
    EXPECT_EQ(late, 0x7003U);
    // Each of them is counted.
    for (std::uint32_t topic = 0x7001U; topic <= 0x7003U; ++topic) {
        EXPECT_EQ(qos.GetViolationCount(topic).value, 1U);
    }
}

TEST_F(DdsQosEnforcerTest, OnlyRegisteredTopicsHaveACounter) {
    EXPECT_EQ(qos_.GetViolationCount(0x9999U).error, ErrorCode::kServiceNotFound);
    // The free entries carry this number.
    EXPECT_EQ(qos_.GetViolationCount(kInvalidTopicId).error, ErrorCode::kServiceNotFound);
}

TEST_F(DdsQosEnforcerTest, ProfileTableFull) {
    for (std::uint32_t i = 1U; i < kMaxQosProfiles; ++i) {
        ASSERT_TRUE(qos_.RegisterProfile(MakeProfile(i, 50U)).ok);
    }
    EXPECT_EQ(qos_.RegisterProfile(MakeProfile(0x9999U, 50U)).error, ErrorCode::kRegistryFull);
}

TEST(DdsQosLifecycle, NothingWorksBeforeInit) {
    DdsQosEnforcer qos;
    std::uint32_t late = 0U;
    EXPECT_EQ(qos.RegisterProfile(MakeProfile(1U, 50U)).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(qos.ValidateSample(1U, 1U).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(qos.CheckDeadlines(late).error, ErrorCode::kNotInitialized);
}

TEST_F(DdsQosEnforcerTest, DoubleInitFails) {
    EXPECT_FALSE(qos_.Init().ok);
}

// =============================================================================
// TEST SUITE 6: DeadSubscriberMonitor
// =============================================================================

static std::uint16_t g_deadSvcId  = 0U;
static std::uint16_t g_deadEvtId  = 0U;
static std::uint8_t  g_deathCount = 0U;

static void OnDeadCallback(std::uint16_t svcId,
                             std::uint16_t evtId) noexcept {
    g_deadSvcId  = svcId;
    g_deadEvtId  = evtId;
    ++g_deathCount;
}

class DeadSubscriberMonitorTest : public ::testing::Test {
protected:
    void SetUp() override {
        g_deathCount = 0U;
        g_deadSvcId  = 0U;
        g_deadEvtId  = 0U;
        ASSERT_TRUE(mon_.Init().ok);
    }
    DeadSubscriberMonitor mon_;
};

TEST_F(DeadSubscriberMonitorTest, RegisterAndHeartbeat) {
    EXPECT_TRUE(mon_.Register(0x0101U, 0x0010U, OnDeadCallback).ok);
    EXPECT_TRUE(mon_.RecordHeartbeat(0x0101U, 0x0010U).ok);
    auto stats = mon_.GetStats();
    EXPECT_EQ(stats.totalActive, 1U);
    EXPECT_EQ(stats.totalAlive,  1U);
}

TEST_F(DeadSubscriberMonitorTest, NullCallbackFails) {
    auto r = mon_.Register(0x0101U, 0x0010U, nullptr);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kNullPointer);
}

TEST_F(DeadSubscriberMonitorTest, DuplicateRegisterFails) {
    EXPECT_TRUE(mon_.Register(0x0101U, 0x0010U, OnDeadCallback).ok);
    EXPECT_FALSE(mon_.Register(0x0101U, 0x0010U, OnDeadCallback).ok);
}

TEST_F(DeadSubscriberMonitorTest, HeartbeatUnknownSubscriberFails) {
    auto r = mon_.RecordHeartbeat(0xAAAAU, 0xBBBBU);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kServiceNotFound);
}

TEST_F(DeadSubscriberMonitorTest, DeregisterRemovesSubscriber) {
    EXPECT_TRUE(mon_.Register(0x0101U, 0x0010U, OnDeadCallback).ok);
    EXPECT_TRUE(mon_.Deregister(0x0101U, 0x0010U).ok);
    EXPECT_EQ(mon_.GetStats().totalActive, 0U);
}

TEST_F(DeadSubscriberMonitorTest, DeregisterUnknownFails) {
    auto r = mon_.Deregister(0x9999U, 0x9999U);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kServiceNotFound);
}

TEST_F(DeadSubscriberMonitorTest, ScanWithActiveSubDoesNotEvict) {
    EXPECT_TRUE(mon_.Register(0x0101U, 0x0010U, OnDeadCallback).ok);
    EXPECT_TRUE(mon_.RecordHeartbeat(0x0101U, 0x0010U).ok);
    std::uint8_t const n = mon_.ScanAndEvict();
    EXPECT_EQ(n, 0U);
    EXPECT_EQ(g_deathCount, 0U);
}

TEST_F(DeadSubscriberMonitorTest, TableFullFails) {
    for (std::uint8_t i = 0U; i < kMaxMonitoredSubs; ++i) {
        EXPECT_TRUE(mon_.Register(
            static_cast<std::uint16_t>(0x0100U + i), 0x0001U,
            OnDeadCallback).ok);
    }
    auto r = mon_.Register(0x0200U, 0x0001U, OnDeadCallback);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kRegistryFull);
}

TEST_F(DeadSubscriberMonitorTest, EventsOfOneServiceAreIndependent) {
    ASSERT_TRUE(mon_.Register(0x0101U, 0x0010U, OnDeadCallback).ok);
    EXPECT_FALSE(mon_.RecordHeartbeat(0x0101U, 0x0011U).ok);
    EXPECT_FALSE(mon_.Deregister(0x0101U, 0x0011U).ok);
    EXPECT_TRUE(mon_.Register(0x0101U, 0x0011U, OnDeadCallback).ok);
    EXPECT_EQ(mon_.GetStats().totalActive, 2U);
}

TEST_F(DeadSubscriberMonitorTest, ASilentSubscriberIsWarnedAboutAndThenRemoved) {
    ManualClock clock;
    ASSERT_TRUE(mon_.Register(0x0101U, 0x0010U, OnDeadCallback).ok);
    clock.Advance(kHeartbeatIntervalMs);
    EXPECT_EQ(mon_.ScanAndEvict(), 0U);
    EXPECT_EQ(mon_.GetStats().totalAlive, 1U);
    clock.Advance(1);
    EXPECT_EQ(mon_.ScanAndEvict(), 0U);
    EXPECT_EQ(mon_.GetStats().totalAlive, 0U);
    EXPECT_EQ(mon_.GetStats().totalWarning, 1U);
    clock.Advance(kDeadTimeoutMs - kHeartbeatIntervalMs - 1U);
    EXPECT_EQ(mon_.ScanAndEvict(), 0U); // exactly the limit
    EXPECT_EQ(g_deathCount, 0U);
    clock.Advance(1);
    EXPECT_EQ(mon_.ScanAndEvict(), 1U);
    EXPECT_EQ(g_deathCount, 1U);
    EXPECT_EQ(g_deadSvcId, 0x0101U);
    EXPECT_EQ(g_deadEvtId, 0x0010U);
    EXPECT_EQ(mon_.GetStats().totalActive, 0U);
    EXPECT_EQ(mon_.GetStats().evictedTotal, 1U);
    EXPECT_EQ(mon_.ScanAndEvict(), 0U);
}

static void RemoveFromDispatch(std::uint16_t svcId, std::uint16_t evtId) noexcept {
    static_cast<void>(g_manager->Unsubscribe(svcId, evtId, TestHandler));
}

TEST_F(DeadSubscriberMonitorTest, ASilentSubscriberLosesItsPlaceInTheDispatch) {
    ManualClock clock;
    auto const  manager = std::make_unique<SoaServiceManager>();
    g_manager       = manager.get();
    g_callbackCount = 0U;
    ASSERT_TRUE(manager->Init().ok);
    for (std::uint8_t i = 0U; i < kMaxSubscribers; ++i) {
        ASSERT_TRUE(manager->Subscribe(0x0101U, i, TestHandler).ok);
        ASSERT_TRUE(mon_.Register(0x0101U, i, RemoveFromDispatch).ok);
    }
    clock.Advance(kDeadTimeoutMs + 1U);
    ASSERT_TRUE(mon_.RecordHeartbeat(0x0101U, 7U).ok); // one is alive
    EXPECT_EQ(mon_.ScanAndEvict(), kMaxSubscribers - 1U);
    for (std::uint8_t i = 0U; i < kMaxSubscribers; ++i) {
        ASSERT_TRUE(manager->PublishEvent(MakeEvent(0x0101U, i, 1U)).ok);
    }
    manager->ProcessEvents();
    EXPECT_EQ(g_callbackCount, 1U);
    EXPECT_EQ(g_lastEventId, 7U);
    // The other places can be used again.
    for (std::uint8_t i = 1U; i < kMaxSubscribers; ++i) {
        EXPECT_TRUE(manager->Subscribe(0x0202U, i, TestHandler).ok);
    }
    EXPECT_FALSE(manager->Subscribe(0x0202U, 0U, TestHandler).ok);
}

static DeadSubscriberMonitor* g_monitor = nullptr;

static void RegisterAgain(std::uint16_t svcId, std::uint16_t evtId) noexcept {
    g_deathCount = static_cast<std::uint8_t>(
        g_deathCount + (g_monitor->Register(svcId, evtId, RegisterAgain).ok ? 1U : 0U));
}

TEST_F(DeadSubscriberMonitorTest, TheCallbackCanRegisterTheSubscriberAgain) {
    ManualClock clock;
    g_monitor = &mon_;
    for (std::uint8_t i = 0U; i < kMaxMonitoredSubs; ++i) { // no other place is free
        ASSERT_TRUE(mon_.Register(0x0101U, i, RegisterAgain).ok);
    }
    clock.Advance(kDeadTimeoutMs + 1U);
    EXPECT_EQ(mon_.ScanAndEvict(), kMaxMonitoredSubs);
    EXPECT_EQ(g_deathCount, kMaxMonitoredSubs);
    EXPECT_EQ(mon_.GetStats().totalAlive, kMaxMonitoredSubs);
}

TEST_F(DeadSubscriberMonitorTest, AHeartbeatEndsTheWarning) {
    ManualClock clock;
    ASSERT_TRUE(mon_.Register(0x0101U, 0x0010U, OnDeadCallback).ok);
    clock.Advance(kDeadTimeoutMs);
    EXPECT_EQ(mon_.ScanAndEvict(), 0U);
    EXPECT_EQ(mon_.GetStats().totalWarning, 1U);
    ASSERT_TRUE(mon_.RecordHeartbeat(0x0101U, 0x0010U).ok);
    EXPECT_EQ(mon_.GetStats().totalAlive, 1U);
    clock.Advance(kHeartbeatIntervalMs);
    EXPECT_EQ(mon_.ScanAndEvict(), 0U);
    EXPECT_EQ(mon_.GetStats().totalAlive, 1U);
}

TEST_F(DeadSubscriberMonitorTest, AClockSetBackRemovesNobody) {
    ManualClock clock;
    ASSERT_TRUE(mon_.Register(0x0101U, 0x0010U, OnDeadCallback).ok);
    clock.Advance(-1000);
    EXPECT_EQ(mon_.ScanAndEvict(), 0U);
    clock.SetFailing(true); // read as time 0
    EXPECT_EQ(mon_.ScanAndEvict(), 0U);
    EXPECT_EQ(mon_.GetStats().totalAlive, 1U);
}

TEST_F(DeadSubscriberMonitorTest, ADamagedEntryIsCountedAndRemoved) {
    ManualClock clock;
    ASSERT_TRUE(mon_.Register(0x0101U, 0x0010U, OnDeadCallback).ok);
    LivenessEntry& entry = (mon_.*MemberOf(LivenessTable{}))[0U];
    entry.health.store(0x7FU); // no value of SubscriberHealth
    EXPECT_EQ(mon_.GetStats().totalDead, 1U);
    entry.onDead = nullptr;
    clock.Advance(kDeadTimeoutMs + 1U);
    EXPECT_EQ(mon_.ScanAndEvict(), 1U);
    EXPECT_EQ(g_deathCount, 0U);
    EXPECT_EQ(mon_.GetStats().totalActive, 0U);
}

TEST(DeadSubscriberMonitorLifecycle, NothingWorksBeforeInit) {
    DeadSubscriberMonitor mon;
    EXPECT_EQ(mon.Register(1U, 1U, OnDeadCallback).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(mon.RecordHeartbeat(1U, 1U).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(mon.Deregister(1U, 1U).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(mon.ScanAndEvict(), 0U);
}

TEST_F(DeadSubscriberMonitorTest, DoubleInitFails) {
    EXPECT_FALSE(mon_.Init().ok);
}

// =============================================================================
// TEST SUITE 7: Result<T> type
// =============================================================================

TEST(ResultTypeTest, OkCarriesValue) {
    auto r = Result<int>::Ok(42);
    EXPECT_TRUE(r.ok);
    EXPECT_EQ(r.value, 42);
    EXPECT_EQ(r.error, ErrorCode::kOk);
}

TEST(ResultTypeTest, ErrCarriesCode) {
    auto r = Result<int>::Err(ErrorCode::kTimeout);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kTimeout);
}

TEST(ResultTypeTest, VoidResultOk) {
    auto r = VoidResult::Ok();
    EXPECT_TRUE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kOk);
}

TEST(ResultTypeTest, VoidResultErr) {
    auto r = VoidResult::Err(ErrorCode::kUnauthorized);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kUnauthorized);
}

// =============================================================================
// Main
// =============================================================================

int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
