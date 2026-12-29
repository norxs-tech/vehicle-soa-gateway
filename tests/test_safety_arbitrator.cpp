// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_safety_arbitrator.cpp
 * @brief       Unit test suite for SafetyArbitrator: state machine and IPC commands.
 *
 *              Test categories:
 *                T1  Lifecycle (Init, double-Init, null IPC)
 *                T2  Physical envelope invariant validators
 *                T3  Sensor fault ingestion (IngestFault, RecordHeartbeat)
 *                T4  Degradation matrix: single-domain faults
 *                T5  Degradation matrix: multi-domain fault combinations
 *                T6  Emergency stop after an integrity violation, latched
 *                T7  Heartbeat timeout → auto-promote to kFailed
 *                T8  SoaEvent decoding (IngestSoaEvent)
 *                T9  Fault injection interface (InjectFault)
 *                T10 State observation APIs
 *                T11 Transition log and audit trail
 *                T12 Listener registration and callback dispatch
 *                T13 SafeStateCommand serialization to IPC
 *                T14 Mandatory domain MRC escalation
 *                T15 Request of an external monitor (RequestMinimumState)
 *
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, ISO 26262, UN R155
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#include <gtest/gtest.h>
#include <cstring>
#include <array>
#include <limits>
#include <unistd.h>

#include "SafetyArbitrator.hpp"
#include "IpcBridge.hpp"
#include "SoaServiceManager.hpp"
#include "fault_injection.hpp"
#include "test_clock.hpp"

using namespace norxs::soa;

// ============================================================================
// Test Fixtures & Helpers
// ============================================================================

/// Memory in the place of the SRAM that the gateway shares with the Cortex-M7
alignas(64) static std::array<std::uint8_t, sizeof(IpcRingBuffer)> g_sramBuf{};

static IpcRingBuffer* SramPtr() noexcept {
    return reinterpret_cast<IpcRingBuffer*>(g_sramBuf.data());
}

/// Listener tracking
static std::uint8_t      g_listenerCallCount{ 0U };
static SafeStateCommand  g_lastListenerCmd{};

static void TestListener(SafeStateCommand const& cmd) noexcept {
    ++g_listenerCallCount;
    g_lastListenerCmd = cmd;
}

/// Bitmask helpers
static constexpr std::uint8_t DomainBit(SensorDomain d) noexcept {
    return static_cast<std::uint8_t>(1U << static_cast<std::uint8_t>(d));
}

/// Private members in which the tests place a fault
struct DomainTable {
    using Type = std::array<DomainState, kMaxSensorDomains> SafetyArbitrator::*;
    friend Type MemberOf(DomainTable) noexcept;
};
template struct ExposeMember<DomainTable, &SafetyArbitrator::domains_>;

struct ListenerTable {
    using Type = std::array<SafeStateListener, kMaxArbitratorListeners> SafetyArbitrator::*;
    friend Type MemberOf(ListenerTable) noexcept;
};
template struct ExposeMember<ListenerTable, &SafetyArbitrator::listeners_>;

struct RequestedState {
    using Type = std::atomic<std::uint8_t> SafetyArbitrator::*;
    friend Type MemberOf(RequestedState) noexcept;
};
template struct ExposeMember<RequestedState, &SafetyArbitrator::requestedMinimum_>;

struct ChannelToM7 {
    using Type = IpcBridge* SafetyArbitrator::*;
    friend Type MemberOf(ChannelToM7) noexcept;
};
template struct ExposeMember<ChannelToM7, &SafetyArbitrator::ipc_>;

// ============================================================================
// Base fixture: initialized IpcBridge + SafetyArbitrator
// ============================================================================

class SafetyArbitratorTest : public ::testing::Test {
protected:
    void SetUp() override {
        g_sramBuf.fill(0U);
        g_listenerCallCount = 0U;
        g_lastListenerCmd   = SafeStateCommand{};

        // Construct IpcBridge via placement-new (const ring_ member)
        bridge_ = new (bridgeBuf_) IpcBridge(SramPtr());
        ASSERT_TRUE(bridge_->Init().ok);

        // Construct SafetyArbitrator
        arb_ = new (arbBuf_) SafetyArbitrator(bridge_);

        // Mandatory: LiDAR (bit 0) + Radar (bit 1)
        std::uint8_t const mandatory =
            DomainBit(SensorDomain::kLidar) | DomainBit(SensorDomain::kRadar);
        ASSERT_TRUE(arb_->Init(mandatory).ok);
    }

    void TearDown() override {
        arb_->~SafetyArbitrator();
        bridge_->~IpcBridge();
    }

    /// Helper: inject a fault and run one arbitration cycle
    VoidResult Fault(SensorDomain d,
                     SensorHealth h = SensorHealth::kFailed,
                     std::uint32_t dtc = 0xDEADU) {
        return arb_->InjectFault(d, h, dtc);
    }

    /// Helper: run arbitration and return the resulting state
    SafeState ArbitrateAndGetState() {
        (void)arb_->Arbitrate();
        return arb_->GetCurrentState();
    }

    /// Helper: a sign of life of every domain
    void BeatAll() {
        for (std::uint8_t i = 0U; i < kNumSensorDomains; ++i) {
            ASSERT_TRUE(Fault(static_cast<SensorDomain>(i), SensorHealth::kNominal, 0U).ok);
        }
    }

    alignas(IpcBridge)        std::uint8_t bridgeBuf_[sizeof(IpcBridge)]{};
    alignas(SafetyArbitrator) std::uint8_t arbBuf_[sizeof(SafetyArbitrator)]{};
    IpcBridge*        bridge_{ nullptr };
    SafetyArbitrator* arb_{ nullptr };
};

// ============================================================================
// T1: Lifecycle
// ============================================================================

TEST_F(SafetyArbitratorTest, T1_InitialStateIsFullOperation) {
    EXPECT_EQ(arb_->GetCurrentState(), SafeState::kFullOperation);
}

TEST_F(SafetyArbitratorTest, T1_DoubleInitFails) {
    std::uint8_t const mandatory = DomainBit(SensorDomain::kLidar);
    EXPECT_FALSE(arb_->Init(mandatory).ok);
}

TEST(SafetyArbitratorLifecycle, T1_NullIpcFails) {
    alignas(SafetyArbitrator) std::uint8_t buf[sizeof(SafetyArbitrator)]{};
    auto* arb = new (buf) SafetyArbitrator(nullptr);
    EXPECT_FALSE(arb->Init(0U).ok);
    arb->~SafetyArbitrator();
}

TEST_F(SafetyArbitratorTest, T1_ArbitrateBeforeInitFails) {
    alignas(SafetyArbitrator) std::uint8_t buf[sizeof(SafetyArbitrator)]{};
    auto* arb2 = new (buf) SafetyArbitrator(bridge_);
    // NOT calling Init()
    EXPECT_EQ(arb2->Arbitrate().error, ErrorCode::kNotInitialized);
    arb2->~SafetyArbitrator();
}

TEST(SafetyArbitratorLifecycle, T1_NothingWorksBeforeInit) {
    g_sramBuf.fill(0U);
    IpcBridge bridge(SramPtr());
    ASSERT_TRUE(bridge.Init().ok);
    SafetyArbitrator arb(&bridge);
    EXPECT_EQ(arb.RegisterListener(TestListener).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(arb.IngestFault(SensorFaultEvent{}).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(arb.ReportIntegrityViolation().error, ErrorCode::kNotInitialized);
    EXPECT_EQ(arb.RecordHeartbeat(SensorDomain::kLidar).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(arb.IngestSoaEvent(SoaEvent{}).error, ErrorCode::kNotInitialized);
    EXPECT_EQ(arb.Arbitrate().error, ErrorCode::kNotInitialized);
}

// ============================================================================
// T2: Physical Envelope Invariants
// ============================================================================

TEST(PhysicalEnvelope, T2_SteeringAngleNominal) {
    EXPECT_TRUE(SafetyArbitrator::ValidateSteeringAngle(0.0F).ok);
    EXPECT_TRUE(SafetyArbitrator::ValidateSteeringAngle(270.0F).ok);
    EXPECT_TRUE(SafetyArbitrator::ValidateSteeringAngle(-540.0F).ok);
}

TEST(PhysicalEnvelope, T2_SteeringAngleExceedsLimit) {
    auto r = SafetyArbitrator::ValidateSteeringAngle(541.0F);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kInvalidArgument);
}

TEST(PhysicalEnvelope, T2_FrictionCoeffNominal) {
    EXPECT_TRUE(SafetyArbitrator::ValidateFrictionCoeff(0.10F).ok);
    EXPECT_TRUE(SafetyArbitrator::ValidateFrictionCoeff(0.85F).ok);
    EXPECT_TRUE(SafetyArbitrator::ValidateFrictionCoeff(1.05F).ok);
}

TEST(PhysicalEnvelope, T2_FrictionCoeffBelowMin) {
    EXPECT_FALSE(SafetyArbitrator::ValidateFrictionCoeff(0.05F).ok);
}

TEST(PhysicalEnvelope, T2_FrictionCoeffAboveMax) {
    EXPECT_FALSE(SafetyArbitrator::ValidateFrictionCoeff(1.10F).ok);
}

TEST(PhysicalEnvelope, T2_DecelerationNominal) {
    EXPECT_TRUE(SafetyArbitrator::ValidateDeceleration(0.0F).ok);
    EXPECT_TRUE(SafetyArbitrator::ValidateDeceleration(9.81F).ok);
}

TEST(PhysicalEnvelope, T2_DecelerationExceedsLimit) {
    EXPECT_FALSE(SafetyArbitrator::ValidateDeceleration(10.5F).ok);
    EXPECT_FALSE(SafetyArbitrator::ValidateDeceleration(-10.5F).ok);
}

TEST(PhysicalEnvelope, T2_LateralAccelNominal) {
    EXPECT_TRUE(SafetyArbitrator::ValidateLateralAccel(0.0F).ok);
    EXPECT_TRUE(SafetyArbitrator::ValidateLateralAccel(8.5F).ok);
}

TEST(PhysicalEnvelope, T2_LateralAccelExceedsLimit) {
    EXPECT_FALSE(SafetyArbitrator::ValidateLateralAccel(9.0F).ok);
}

TEST(PhysicalEnvelope, T2_NonFiniteValuesAreRejected) {
    float const inf = std::numeric_limits<float>::infinity();
    float const nan = std::numeric_limits<float>::quiet_NaN();
    for (float const v : { nan, inf, -inf }) {
        EXPECT_FALSE(SafetyArbitrator::ValidateSteeringAngle(v).ok);
        EXPECT_FALSE(SafetyArbitrator::ValidateFrictionCoeff(v).ok);
        EXPECT_FALSE(SafetyArbitrator::ValidateDeceleration(v).ok);
        EXPECT_FALSE(SafetyArbitrator::ValidateLateralAccel(v).ok);
    }
}

// ============================================================================
// T3: Fault Ingestion & Heartbeat
// ============================================================================

TEST_F(SafetyArbitratorTest, T3_IngestFaultUpdatesHealth) {
    EXPECT_TRUE(Fault(SensorDomain::kLidar, SensorHealth::kFailed).ok);
    EXPECT_EQ(arb_->GetDomainHealth(SensorDomain::kLidar), SensorHealth::kFailed);
}

TEST_F(SafetyArbitratorTest, T3_IngestFaultInvalidDomainFails) {
    SensorFaultEvent ev{};
    ev.domain = SensorDomain::kInvalid;
    ev.health = SensorHealth::kFailed;
    EXPECT_FALSE(arb_->IngestFault(ev).ok);
}

TEST_F(SafetyArbitratorTest, T3_TheFirstHeartbeatMakesADomainNominal) {
    EXPECT_EQ(arb_->GetDomainHealth(SensorDomain::kCamera), SensorHealth::kUnknown);
    EXPECT_TRUE(arb_->RecordHeartbeat(SensorDomain::kCamera).ok);
    EXPECT_EQ(arb_->GetDomainHealth(SensorDomain::kCamera), SensorHealth::kNominal);
}

TEST_F(SafetyArbitratorTest, T3_AHeartbeatDoesNotClearAReportedFault) {
    ASSERT_TRUE(Fault(SensorDomain::kCamera, SensorHealth::kDegraded).ok);
    EXPECT_TRUE(arb_->RecordHeartbeat(SensorDomain::kCamera).ok);
    EXPECT_EQ(arb_->GetDomainHealth(SensorDomain::kCamera), SensorHealth::kDegraded);
    ASSERT_TRUE(Fault(SensorDomain::kCamera, SensorHealth::kNominal).ok);
    EXPECT_EQ(arb_->GetDomainHealth(SensorDomain::kCamera), SensorHealth::kNominal);
}

TEST_F(SafetyArbitratorTest, T3_RecordHeartbeatInvalidDomainFails) {
    auto r = arb_->RecordHeartbeat(SensorDomain::kInvalid);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.error, ErrorCode::kInvalidArgument);
}

// ============================================================================
// T4: Degradation Matrix: Single-Domain Faults
// ============================================================================

TEST_F(SafetyArbitratorTest, T4_LidarFailedRadarOk_RadarCameraFallback) {
    Fault(SensorDomain::kLidar, SensorHealth::kFailed);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kRadarCameraFallback);
}

TEST_F(SafetyArbitratorTest, T4_RadarFailedLidarOk_LidarCameraFallback) {
    Fault(SensorDomain::kRadar, SensorHealth::kFailed);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kLidarCameraFallback);
}

TEST_F(SafetyArbitratorTest, T4_CameraFailed_LidarRadarFallback) {
    Fault(SensorDomain::kCamera, SensorHealth::kFailed);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kLidarRadarFallback);
}

TEST_F(SafetyArbitratorTest, T4_GnssFailedImuOk_DeadReckoning) {
    Fault(SensorDomain::kGnss, SensorHealth::kFailed);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kDeadReckoningMode);
}

TEST_F(SafetyArbitratorTest, T4_ImuFailed_ReducedDynamics) {
    Fault(SensorDomain::kImu, SensorHealth::kFailed);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kReducedDynamics);
}

TEST_F(SafetyArbitratorTest, T4_AllNominal_FullOperation) {
    // No faults injected: all domains at kUnknown initially.
    // Nominalise all domains.
    for (std::uint8_t i = 0U; i < static_cast<std::uint8_t>(SensorDomain::kInvalid); ++i) {
        arb_->InjectFault(static_cast<SensorDomain>(i), SensorHealth::kNominal, 0U);
        arb_->RecordHeartbeat(static_cast<SensorDomain>(i));
    }
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kFullOperation);
}

// ============================================================================
// T5: Degradation Matrix: Multi-Domain Faults (priority ordering)
// ============================================================================

TEST_F(SafetyArbitratorTest, T5_LidarAndRadarBothFailed_MRC) {
    Fault(SensorDomain::kLidar, SensorHealth::kFailed);
    Fault(SensorDomain::kRadar, SensorHealth::kFailed);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kMinimalRiskCondition);
}

TEST_F(SafetyArbitratorTest, T5_LidarFailedAndCameraFailed_EscalatesToMostSevere) {
    // LiDAR alone → kRadarCameraFallback (1), camera alone → kLidarRadarFallback (3).
    // The more severe state applies: two faults are never less restrictive than one of them.
    Fault(SensorDomain::kLidar,  SensorHealth::kFailed);
    Fault(SensorDomain::kCamera, SensorHealth::kFailed);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kLidarRadarFallback);
}

TEST_F(SafetyArbitratorTest, T5_GnssAndImuFailed_ReducedDynamics) {
    Fault(SensorDomain::kGnss, SensorHealth::kFailed);
    Fault(SensorDomain::kImu,  SensorHealth::kFailed);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kReducedDynamics);
}

TEST_F(SafetyArbitratorTest, T5_ThreeDomainsDown_MRCFromMandatory) {
    // Make LiDAR a mandatory domain and push fault count above threshold
    for (std::uint8_t i = 0U; i <= kFaultThreshold; ++i) {
        Fault(SensorDomain::kLidar, SensorHealth::kFailed);
    }
    Fault(SensorDomain::kCamera, SensorHealth::kFailed);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kMinimalRiskCondition);
}

TEST_F(SafetyArbitratorTest, T5_TheReportsOfAnOptionalDomainDoNotCountForTheMrc) {
    for (std::uint8_t i = 0U; i < kFaultThreshold; ++i) {
        Fault(SensorDomain::kCamera, SensorHealth::kFailed);
    }
    Fault(SensorDomain::kRadar, SensorHealth::kFailed);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kLidarRadarFallback);
}

TEST_F(SafetyArbitratorTest, T5_ADegradedMandatoryDomainCountsWithAFailedOne) {
    for (std::uint8_t i = 0U; i < kFaultThreshold; ++i) {
        Fault(SensorDomain::kLidar, SensorHealth::kDegraded);
    }
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kFullOperation);
    Fault(SensorDomain::kRadar, SensorHealth::kFailed);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kMinimalRiskCondition);
}

// ============================================================================
// T6: Emergency Stop Latch
// ============================================================================

TEST_F(SafetyArbitratorTest, T6_IntegrityViolationStopsAndIsLatched) {
    EXPECT_TRUE(arb_->ReportIntegrityViolation().ok);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kEmergencyStop);

    SafeStateCommand cmd{};
    arb_->GetLastCommand(cmd);
    EXPECT_FLOAT_EQ(cmd.maxSpeedKph, 0.0F);

    // All sensors healthy again: the stop remains.
    for (std::uint8_t i = 0U; i < kNumSensorDomains; ++i) {
        arb_->InjectFault(static_cast<SensorDomain>(i), SensorHealth::kNominal, 0U);
        arb_->RecordHeartbeat(static_cast<SensorDomain>(i));
    }
    for (std::uint8_t i = 0U; i < 5U; ++i) {
        EXPECT_EQ(ArbitrateAndGetState(), SafeState::kEmergencyStop);
    }
    EXPECT_EQ(arb_->GetTransitionCount(), 1U);
}

TEST_F(SafetyArbitratorTest, T6_RecoveryFromMrcIsAllowed) {
    Fault(SensorDomain::kLidar);
    Fault(SensorDomain::kRadar);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kMinimalRiskCondition);
    Fault(SensorDomain::kLidar, SensorHealth::kNominal);
    Fault(SensorDomain::kRadar, SensorHealth::kNominal);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kFullOperation);
}

// ============================================================================
// T7: Heartbeat Timeout
// ============================================================================

TEST_F(SafetyArbitratorTest, T7_SilentMandatoryDomainLeadsToMrc) {
    // LiDAR and radar are mandatory in this fixture. Only LiDAR goes silent.
    auto const beatOthers = [&]() {
        for (std::uint8_t i = 1U; i < kNumSensorDomains; ++i) {
            (void)Fault(static_cast<SensorDomain>(i), SensorHealth::kNominal);
        }
    };
    usleep((kSensorTimeoutMs + 20U) * 1000U);
    beatOthers();
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kRadarCameraFallback);
    beatOthers();
    (void)arb_->Arbitrate();
    beatOthers();
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kMinimalRiskCondition);
    // Only the bit of the LiDAR is set, no bit without a sensor domain.
    EXPECT_EQ(arb_->GetFaultBitmask(), DomainBit(SensorDomain::kLidar));
}

TEST_F(SafetyArbitratorTest, T7_TheTimeoutIsExact) {
    ManualClock clock;
    BeatAll();
    clock.Advance(kSensorTimeoutMs);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kFullOperation);
    clock.Advance(1);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kMinimalRiskCondition);
}

TEST_F(SafetyArbitratorTest, T7_AHeartbeatNewerThanTheReadTimeIsNoTimeout) {
    ManualClock clock;
    BeatAll();
    clock.Advance(-1);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kFullOperation);
    EXPECT_EQ(arb_->GetFaultBitmask(), 0U);
}

TEST_F(SafetyArbitratorTest, T7_WithoutAClockTheVehicleStops) {
    ManualClock clock;
    BeatAll();
    ASSERT_EQ(ArbitrateAndGetState(), SafeState::kFullOperation);
    clock.SetFailing(true);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kEmergencyStop);
    // The stop is latched, also if the clock works again.
    clock.SetFailing(false);
    BeatAll();
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kEmergencyStop);
}

TEST_F(SafetyArbitratorTest, T7_TheFaultCounterDoesNotWrap) {
    // LiDAR is mandatory. A counter that starts again at 0 would hide its loss.
    std::atomic<std::uint64_t>& status = (arb_->*MemberOf(DomainTable{}))[0U].status;
    status.store(DomainState::Pack(SensorHealth::kFailed, 0xFFFFFFFEU));
    ASSERT_TRUE(Fault(SensorDomain::kLidar).ok);
    EXPECT_EQ(DomainState::FaultsOf(status.load()), 0xFFFFFFFFU);
    ASSERT_TRUE(Fault(SensorDomain::kLidar).ok);
    EXPECT_EQ(DomainState::FaultsOf(status.load()), 0xFFFFFFFFU);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kMinimalRiskCondition);
}

TEST_F(SafetyArbitratorTest, T7_NoSensorAtAllLeadsToMrc) {
    usleep((kSensorTimeoutMs + 20U) * 1000U);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kMinimalRiskCondition);
    EXPECT_EQ(arb_->GetFaultBitmask(), 0x7FU);
}

// ============================================================================
// T8: SoaEvent Decoding
// ============================================================================

TEST_F(SafetyArbitratorTest, T8_IngestSoaEventValidPayload) {
    SoaEvent ev{};
    ev.payloadLen  = 12U;
    ev.payload[0U] = static_cast<std::uint8_t>(SensorDomain::kCamera);
    ev.payload[1U] = static_cast<std::uint8_t>(SensorHealth::kFailed);
    // faultCode = 0x00001234
    ev.payload[4U] = 0x34U;
    ev.payload[5U] = 0x12U;
    ev.payload[6U] = 0x00U;
    ev.payload[7U] = 0x00U;
    // timestampMs = 500
    ev.payload[8U]  = 0xF4U;
    ev.payload[9U]  = 0x01U;
    ev.payload[10U] = 0x00U;
    ev.payload[11U] = 0x00U;

    EXPECT_TRUE(arb_->IngestSoaEvent(ev).ok);
    EXPECT_EQ(arb_->GetDomainHealth(SensorDomain::kCamera), SensorHealth::kFailed);
}

TEST_F(SafetyArbitratorTest, T8_IngestSoaEventShortPayloadFails) {
    SoaEvent ev{};
    ev.payloadLen = 4U; // Too short
    EXPECT_FALSE(arb_->IngestSoaEvent(ev).ok);
}

TEST_F(SafetyArbitratorTest, T8_UnknownHealthValueIsRejected) {
    SoaEvent ev{};
    ev.payloadLen  = 12U;
    ev.payload[0U] = static_cast<std::uint8_t>(SensorDomain::kCamera);
    ev.payload[1U] = 0x55U;
    EXPECT_EQ(arb_->IngestSoaEvent(ev).error, ErrorCode::kInvalidArgument);
    EXPECT_EQ(arb_->GetDomainHealth(SensorDomain::kCamera), SensorHealth::kUnknown);
}

// ============================================================================
// T9: Fault Injection Interface
// ============================================================================

TEST_F(SafetyArbitratorTest, T9_InjectFaultSetsHealth) {
    EXPECT_TRUE(arb_->InjectFault(SensorDomain::kRadar,
                                   SensorHealth::kDegraded, 0x0001U).ok);
    EXPECT_EQ(arb_->GetDomainHealth(SensorDomain::kRadar), SensorHealth::kDegraded);
}

TEST_F(SafetyArbitratorTest, T9_InjectFaultNominalRecovery) {
    arb_->InjectFault(SensorDomain::kGnss, SensorHealth::kFailed, 0xFFFFU);
    arb_->InjectFault(SensorDomain::kGnss, SensorHealth::kNominal, 0x0000U);
    EXPECT_EQ(arb_->GetDomainHealth(SensorDomain::kGnss), SensorHealth::kNominal);
}

// ============================================================================
// T10: State Observation APIs
// ============================================================================

TEST_F(SafetyArbitratorTest, T10_GetFaultBitmaskReflectsFaults) {
    arb_->InjectFault(SensorDomain::kLidar, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate(); // UpdateBitmasks called inside
    std::uint8_t const fb = arb_->GetFaultBitmask();
    EXPECT_NE(fb & DomainBit(SensorDomain::kLidar), 0U);
}

TEST_F(SafetyArbitratorTest, T10_GetActiveBitmaskReflectsNominal) {
    arb_->InjectFault(SensorDomain::kRadar, SensorHealth::kNominal, 0U);
    arb_->RecordHeartbeat(SensorDomain::kRadar);
    (void)arb_->Arbitrate();
    std::uint8_t const ab = arb_->GetActiveDomainBitmask();
    EXPECT_NE(ab & DomainBit(SensorDomain::kRadar), 0U);
}

TEST_F(SafetyArbitratorTest, T10_AnUnknownDomainHasNoKnownHealth) {
    BeatAll();
    EXPECT_EQ(arb_->GetDomainHealth(SensorDomain::kLidar), SensorHealth::kNominal);
    EXPECT_EQ(arb_->GetDomainHealth(static_cast<SensorDomain>(kMaxSensorDomains)),
              SensorHealth::kUnknown);
}

TEST_F(SafetyArbitratorTest, T10_GetLastCommandSequenceIncrement) {
    arb_->InjectFault(SensorDomain::kCamera, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();

    SafeStateCommand cmd{};
    arb_->GetLastCommand(cmd);
    EXPECT_GT(cmd.sequenceNum, 0U);
}

TEST_F(SafetyArbitratorTest, T10_GetTransitionCountIncrementsOnChange) {
    std::uint32_t const before = arb_->GetTransitionCount();
    arb_->InjectFault(SensorDomain::kLidar, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();
    EXPECT_GT(arb_->GetTransitionCount(), before);
}

// ============================================================================
// T11: Transition Log & Audit Trail
// ============================================================================

TEST_F(SafetyArbitratorTest, T11_TransitionLogRecordsEntry) {
    arb_->InjectFault(SensorDomain::kRadar, SensorHealth::kFailed, 0xABCDU);
    (void)arb_->Arbitrate();

    std::array<SafeStateTransition, 4U> log{};
    std::uint8_t const n = arb_->DrainTransitionLog(log.data(), 4U);
    EXPECT_EQ(n, 1U);
    EXPECT_EQ(log[0U].fromState, SafeState::kFullOperation);
    EXPECT_EQ(log[0U].toState,   SafeState::kLidarCameraFallback);
    EXPECT_EQ(log[0U].triggerDomain, SensorDomain::kRadar);
}

TEST_F(SafetyArbitratorTest, T11_ARequestHasNoTriggerDomain) {
    ASSERT_TRUE(arb_->RequestMinimumState(SafeState::kReducedDynamics).ok);
    (void)arb_->Arbitrate();
    std::array<SafeStateTransition, 4U> log{};
    ASSERT_EQ(arb_->DrainTransitionLog(log.data(), 4U), 1U);
    EXPECT_EQ(log[0U].toState, SafeState::kReducedDynamics);
    EXPECT_EQ(log[0U].triggerDomain, SensorDomain::kInvalid);
}

TEST_F(SafetyArbitratorTest, T11_MultipleTransitionsLoggedInOrder) {
    // Camera failed → kLidarRadarFallback (3), then GNSS as well → kDeadReckoningMode (4).
    // The radar in between changes nothing: with the camera it needs state 3 again.
    arb_->InjectFault(SensorDomain::kCamera, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();
    arb_->InjectFault(SensorDomain::kRadar, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();
    arb_->InjectFault(SensorDomain::kGnss, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();

    EXPECT_EQ(arb_->GetTransitionCount(), 2U);
    std::array<SafeStateTransition, 4U> log{};
    ASSERT_EQ(arb_->DrainTransitionLog(log.data(), 4U), 2U);
    EXPECT_EQ(log[1U].fromState, SafeState::kFullOperation);
    EXPECT_EQ(log[1U].toState,   SafeState::kLidarRadarFallback);
    EXPECT_EQ(log[0U].fromState, SafeState::kLidarRadarFallback); // the newest entry
    EXPECT_EQ(log[0U].toState,   SafeState::kDeadReckoningMode);
}

TEST_F(SafetyArbitratorTest, T11_DrainWithNullBufferReturnsZero) {
    ASSERT_TRUE(Fault(SensorDomain::kCamera).ok);
    (void)arb_->Arbitrate();
    EXPECT_EQ(arb_->DrainTransitionLog(nullptr, 4U), 0U);
}

TEST_F(SafetyArbitratorTest, T11_TheLogIsReadUpToTheSizeOfTheBuffer) {
    std::array<SafeStateTransition, 3U> log{};
    ASSERT_TRUE(Fault(SensorDomain::kCamera).ok);
    (void)arb_->Arbitrate();
    ASSERT_TRUE(Fault(SensorDomain::kLidar).ok);
    ASSERT_TRUE(Fault(SensorDomain::kRadar).ok);
    (void)arb_->Arbitrate();
    log[0U].sequenceNum = 77U;
    EXPECT_EQ(arb_->DrainTransitionLog(log.data(), 0U), 0U);
    EXPECT_EQ(log[0U].sequenceNum, 77U);
    // Newest first
    EXPECT_EQ(arb_->DrainTransitionLog(log.data(), 1U), 1U);
    EXPECT_EQ(log[0U].toState, SafeState::kMinimalRiskCondition);
    EXPECT_EQ(log[1U].toState, SafeState::kEmergencyStop); // untouched
    EXPECT_EQ(arb_->DrainTransitionLog(log.data(), 3U), 2U);
    EXPECT_EQ(log[1U].toState, SafeState::kLidarRadarFallback);
}

TEST_F(SafetyArbitratorTest, T11_AFullLogKeepsTheNewestTransitions) {
    ManualClock clock;
    BeatAll();
    std::uint32_t const transitions = kMaxTransitionLog + 3U;
    for (std::uint32_t i = 0U; i < transitions; ++i) {
        bool const failed = (i % 2U) == 0U;
        ASSERT_TRUE(Fault(SensorDomain::kCamera,
                          failed ? SensorHealth::kFailed : SensorHealth::kNominal).ok);
        (void)arb_->Arbitrate();
    }
    ASSERT_EQ(arb_->GetTransitionCount(), transitions);
    std::array<SafeStateTransition, kMaxTransitionLog + 1U> log{};
    ASSERT_EQ(arb_->DrainTransitionLog(log.data(), kMaxTransitionLog + 1U), kMaxTransitionLog);
    for (std::uint32_t i = 0U; i < kMaxTransitionLog; ++i) {
        EXPECT_EQ(log[i].sequenceNum, transitions - i);
    }
}

TEST_F(SafetyArbitratorTest, T11_TransitionSequenceNumMonotone) {
    arb_->InjectFault(SensorDomain::kLidar,  SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();
    arb_->InjectFault(SensorDomain::kCamera, SensorHealth::kFailed, 0U);
    arb_->InjectFault(SensorDomain::kLidar,  SensorHealth::kNominal, 0U);
    arb_->RecordHeartbeat(SensorDomain::kLidar);
    (void)arb_->Arbitrate();

    std::array<SafeStateTransition, 8U> log{};
    ASSERT_EQ(arb_->DrainTransitionLog(log.data(), 8U), 2U);
    EXPECT_EQ(log[0U].sequenceNum, 2U); // newest first
    EXPECT_EQ(log[1U].sequenceNum, 1U);
}

// ============================================================================
// T12: Listener Registration & Callback Dispatch
// ============================================================================

TEST_F(SafetyArbitratorTest, T12_ListenerCalledOnTransition) {
    ASSERT_TRUE(arb_->RegisterListener(TestListener).ok);
    arb_->InjectFault(SensorDomain::kLidar, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();
    EXPECT_EQ(g_listenerCallCount, 1U);
    EXPECT_EQ(g_lastListenerCmd.state, SafeState::kRadarCameraFallback);
}

TEST_F(SafetyArbitratorTest, T12_ListenerNotCalledWhenStateUnchanged) {
    ASSERT_TRUE(arb_->RegisterListener(TestListener).ok);
    (void)arb_->Arbitrate();
    (void)arb_->Arbitrate();
    EXPECT_EQ(arb_->GetCurrentState(), SafeState::kFullOperation);
    EXPECT_EQ(g_listenerCallCount, 0U);
}

TEST_F(SafetyArbitratorTest, T12_NullListenerFails) {
    EXPECT_FALSE(arb_->RegisterListener(nullptr).ok);
}

TEST_F(SafetyArbitratorTest, T12_ALostListenerDoesNotSilenceTheOthers) {
    ASSERT_TRUE(arb_->RegisterListener(TestListener).ok);
    ASSERT_TRUE(arb_->RegisterListener(TestListener).ok);
    (arb_->*MemberOf(ListenerTable{}))[0U] = nullptr;
    ASSERT_TRUE(Fault(SensorDomain::kCamera).ok);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kLidarRadarFallback);
    EXPECT_EQ(g_listenerCallCount, 1U);
}

TEST_F(SafetyArbitratorTest, T12_ListenerTableFull) {
    for (std::uint8_t i = 0U; i < kMaxArbitratorListeners; ++i) {
        EXPECT_TRUE(arb_->RegisterListener(TestListener).ok);
    }
    EXPECT_FALSE(arb_->RegisterListener(TestListener).ok);
}

TEST_F(SafetyArbitratorTest, T12_ListenerReceivesCorrectSpeedCap) {
    ASSERT_TRUE(arb_->RegisterListener(TestListener).ok);
    arb_->InjectFault(SensorDomain::kCamera, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();
    // kLidarRadarFallback → max speed 30 kph
    EXPECT_FLOAT_EQ(g_lastListenerCmd.maxSpeedKph, kDegradedMaxSpeedKph);
}

// ============================================================================
// T13: SafeStateCommand Serialization & IPC
// ============================================================================

TEST_F(SafetyArbitratorTest, T13_CommandWrittenToIpcOnTransition) {
    std::uint32_t const headBefore = SramPtr()->head;
    arb_->InjectFault(SensorDomain::kLidar, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();
    // IPC head should have advanced
    EXPECT_GT(SramPtr()->head, headBefore);
}

TEST_F(SafetyArbitratorTest, T13_CommandMagicIsCorrect) {
    arb_->InjectFault(SensorDomain::kRadar, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();

    SafeStateCommand cmd{};
    arb_->GetLastCommand(cmd);
    EXPECT_EQ(cmd.magic, kArbitratorMagic);
}

TEST_F(SafetyArbitratorTest, T13_MrcSetsSpeedCap) {
    Fault(SensorDomain::kLidar);
    Fault(SensorDomain::kRadar);
    (void)arb_->Arbitrate();

    SafeStateCommand cmd{};
    arb_->GetLastCommand(cmd);
    EXPECT_FLOAT_EQ(cmd.maxSpeedKph, kMrcMaxSpeedKph);
}

TEST_F(SafetyArbitratorTest, T13_UndeliveredCommandIsSentAgain) {
    // The M7 has not read anything: the ring buffer is full.
    SoaEvent filler{};
    while (bridge_->Send(filler).ok) {}

    Fault(SensorDomain::kLidar);
    Fault(SensorDomain::kRadar);
    EXPECT_EQ(arb_->Arbitrate().error, ErrorCode::kE2eViolation);
    EXPECT_EQ(arb_->GetCurrentState(), SafeState::kMinimalRiskCondition);
    EXPECT_EQ(arb_->Arbitrate().error, ErrorCode::kE2eViolation);  // still full

    std::uint32_t const at = SramPtr()->head;
    SramPtr()->tail = at;  // the M7 has read everything
    EXPECT_TRUE(arb_->Arbitrate().ok);
    IpcSlot const& slot = SramPtr()->slots[at];
    EXPECT_EQ(slot.serviceId, 0xFF00U);
    EXPECT_EQ(slot.payload[4U],
              static_cast<std::uint8_t>(SafeState::kMinimalRiskCondition));
    EXPECT_EQ(arb_->GetTransitionCount(), 1U);

    std::uint32_t const after = SramPtr()->head;
    EXPECT_TRUE(arb_->Arbitrate().ok);     // delivered once, not repeated
    EXPECT_EQ(SramPtr()->head, after);
}

TEST_F(SafetyArbitratorTest, T13_ALostChannelIsReportedInEveryCycle) {
    arb_->*MemberOf(ChannelToM7{}) = nullptr;
    ASSERT_TRUE(Fault(SensorDomain::kCamera).ok);
    EXPECT_EQ(arb_->Arbitrate().error, ErrorCode::kE2eViolation);
    EXPECT_EQ(arb_->GetCurrentState(), SafeState::kLidarRadarFallback);
    EXPECT_EQ(arb_->Arbitrate().error, ErrorCode::kE2eViolation);
    arb_->*MemberOf(ChannelToM7{}) = bridge_;
    EXPECT_TRUE(arb_->Arbitrate().ok);
    EXPECT_EQ(SramPtr()->head, 1U); // delivered now
}

TEST_F(SafetyArbitratorTest, T13_TheDurationOfATransitionIsMeasured) {
    ManualClock clock;
    SafeStateCommand cmd{};
    BeatAll();
    ASSERT_TRUE(Fault(SensorDomain::kCamera).ok);
    // The time is read for the timeouts and at the start, then the transition takes 50 ms.
    clock.AdvanceAfter(2U, kSafeStateTransitionMs);
    EXPECT_TRUE(arb_->Arbitrate().ok);
    arb_->GetLastCommand(cmd);
    EXPECT_EQ(cmd.transitionMs, kSafeStateTransitionMs);

    BeatAll();
    clock.AdvanceAfter(2U, kSafeStateTransitionMs + 1U);
    EXPECT_EQ(arb_->Arbitrate().error, ErrorCode::kTimeout);
    EXPECT_EQ(arb_->GetCurrentState(), SafeState::kFullOperation);

    // A clock set back during the transition is no duration of 49 days.
    ASSERT_TRUE(Fault(SensorDomain::kCamera).ok);
    clock.AdvanceAfter(2U, -30);
    EXPECT_TRUE(arb_->Arbitrate().ok);
    arb_->GetLastCommand(cmd);
    EXPECT_EQ(cmd.transitionMs, 0U);
}

TEST_F(SafetyArbitratorTest, T13_FullOperationSpeedCapIs130) {
    // Ensure full operation command has correct speed cap
    for (std::uint8_t i = 0U; i < static_cast<std::uint8_t>(SensorDomain::kInvalid); ++i) {
        arb_->InjectFault(static_cast<SensorDomain>(i), SensorHealth::kNominal, 0U);
        arb_->RecordHeartbeat(static_cast<SensorDomain>(i));
    }
    // Trigger a camera fault then recover to force a transition to FullOperation
    arb_->InjectFault(SensorDomain::kCamera, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();
    arb_->InjectFault(SensorDomain::kCamera, SensorHealth::kNominal, 0U);
    arb_->RecordHeartbeat(SensorDomain::kCamera);
    (void)arb_->Arbitrate();

    SafeStateCommand cmd{};
    arb_->GetLastCommand(cmd);
    EXPECT_EQ(cmd.state, SafeState::kFullOperation);
    EXPECT_FLOAT_EQ(cmd.maxSpeedKph, 130.0F);
}

// ============================================================================
// T14: Mandatory Domain MRC Escalation
// ============================================================================

TEST_F(SafetyArbitratorTest, T14_MandatoryDomainAboveThresholdEscalatesToMRC) {
    // LiDAR is mandatory (bit 0). Push it past kFaultThreshold consecutive faults.
    for (std::uint32_t i = 0U; i <= static_cast<std::uint32_t>(kFaultThreshold); ++i) {
        arb_->InjectFault(SensorDomain::kLidar, SensorHealth::kFailed,
                          static_cast<std::uint32_t>(0x1000U + i));
    }
    (void)arb_->Arbitrate();
    EXPECT_EQ(arb_->GetCurrentState(), SafeState::kMinimalRiskCondition);
}

TEST_F(SafetyArbitratorTest, T14_NonMandatoryDomainBelowThresholdNoMRC) {
    // USS (bit 6) is not mandatory: single fault should not trigger MRC
    arb_->InjectFault(SensorDomain::kUss, SensorHealth::kFailed, 0U);
    (void)arb_->Arbitrate();
    EXPECT_NE(arb_->GetCurrentState(), SafeState::kMinimalRiskCondition);
}

// ============================================================================
// T15: Global Adaptor
// ============================================================================

TEST_F(SafetyArbitratorTest, T15_GlobalAdaptorForwardsEvent) {
    SetGlobalArbitrator(arb_);

    SoaEvent ev{};
    ev.payloadLen  = 12U;
    ev.payload[0U] = static_cast<std::uint8_t>(SensorDomain::kGnss);
    ev.payload[1U] = static_cast<std::uint8_t>(SensorHealth::kFailed);

    SoaArbitratorEventHandler(ev);
    EXPECT_EQ(arb_->GetDomainHealth(SensorDomain::kGnss), SensorHealth::kFailed);

    // Clean up global pointer
    SetGlobalArbitrator(nullptr);
}

TEST(GlobalAdaptor, T15_NullGlobalDoesNotCrash) {
    SetGlobalArbitrator(nullptr);
    SoaEvent ev{};
    ev.payloadLen = 12U;
    // Must not crash
    SoaArbitratorEventHandler(ev);
}

// ============================================================================
// Main
// ============================================================================

int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}

// ============================================================================
// T15: Request of an external monitor
// ============================================================================

TEST_F(SafetyArbitratorTest, T15_RequestRestrictsAndIsWithdrawn) {
    EXPECT_TRUE(arb_->RequestMinimumState(SafeState::kReducedDynamics).ok);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kReducedDynamics);

    // The arbitrator itself has sent the command, with its own counter.
    SafeStateCommand cmd{};
    arb_->GetLastCommand(cmd);
    EXPECT_EQ(cmd.sequenceNum, 1U);
    EXPECT_FLOAT_EQ(cmd.maxSpeedKph, kDegradedMaxSpeedKph);
    EXPECT_EQ(SramPtr()->head, 1U);

    // The request stays in force without being repeated.
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kReducedDynamics);
    EXPECT_EQ(arb_->GetTransitionCount(), 1U);

    EXPECT_TRUE(arb_->RequestMinimumState(SafeState::kFullOperation).ok);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kFullOperation);
}

TEST_F(SafetyArbitratorTest, T15_RequestNeverRelaxesAFaultState) {
    Fault(SensorDomain::kLidar);
    Fault(SensorDomain::kRadar);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kMinimalRiskCondition);

    EXPECT_TRUE(arb_->RequestMinimumState(SafeState::kReducedDynamics).ok);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kMinimalRiskCondition);
    EXPECT_TRUE(arb_->RequestMinimumState(SafeState::kFullOperation).ok);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kMinimalRiskCondition);
}

TEST_F(SafetyArbitratorTest, T15_RequestNeverReleasesTheEmergencyStop) {
    EXPECT_TRUE(arb_->ReportIntegrityViolation().ok);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kEmergencyStop);
    EXPECT_TRUE(arb_->RequestMinimumState(SafeState::kFullOperation).ok);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kEmergencyStop);
}

TEST_F(SafetyArbitratorTest, T15_ADamagedRequestStopsTheVehicle) {
    BeatAll();
    (arb_->*MemberOf(RequestedState{})).store(0x7FU); // no value of SafeState
    EXPECT_TRUE(arb_->Arbitrate().ok);
    SafeStateCommand cmd{};
    arb_->GetLastCommand(cmd);
    EXPECT_FLOAT_EQ(cmd.maxSpeedKph, 0.0F);
    EXPECT_FLOAT_EQ(cmd.maxDecelMps2, kMaxLongitudinalDecelMps2);
}

TEST_F(SafetyArbitratorTest, T15_InvalidRequestKeepsThePreviousOne) {
    EXPECT_TRUE(arb_->RequestMinimumState(SafeState::kDeadReckoningMode).ok);
    EXPECT_EQ(arb_->RequestMinimumState(SafeState::kEmergencyStop).error,
              ErrorCode::kInvalidArgument);
    EXPECT_EQ(arb_->RequestMinimumState(static_cast<SafeState>(200U)).error,
              ErrorCode::kInvalidArgument);
    EXPECT_EQ(ArbitrateAndGetState(), SafeState::kDeadReckoningMode);
}

TEST(SafetyArbitratorLifecycle, T15_RequestBeforeInitFails) {
    IpcBridge bridge(SramPtr());
    SafetyArbitrator arb(&bridge);
    EXPECT_EQ(arb.RequestMinimumState(SafeState::kReducedDynamics).error,
              ErrorCode::kNotInitialized);
}
