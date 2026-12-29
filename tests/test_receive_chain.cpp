// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_receive_chain.cpp
 * @brief       Integration test of the inbound path in docs/architecture.md, section 4:
 *              from a SOME/IP frame on the network to the command that the Cortex-M7
 *              reads. The SOME/IP adapter and the receive task belong to the test. They
 *              show how an integration connects the modules.
 *
 *              A frame carries a freshness counter and a CMAC behind its payload:
 *
 *                  0  service ID, event ID (2 + 2 bytes)
 *                  4  length from offset 8 to the end of the frame
 *                  8  client ID, session ID (2 + 2 bytes)
 *                 12  protocol version, interface version, message type, return code
 *                 16  payload
 *                  n  freshness counter of the client (4 bytes)
 *                n+4  CMAC over all bytes in front of it (16 bytes)
 *
 *              Numbers are big-endian.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, AUTOSAR SOME/IP, UN R155
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include <gtest/gtest.h>
#include <array>
#include <cstring>
#include <deque>
#include <memory>

#include "HseAdapter.hpp"
#include "IamSecurityController.hpp"
#include "IpcBridge.hpp"
#include "NetworkAdapter.hpp"
#include "RateLimiter.hpp"
#include "SafetyArbitrator.hpp"
#include "hse_model.hpp"
#include "test_clock.hpp"

using namespace norxs::soa;

namespace {

constexpr std::uint16_t kSensorService = 0x1201U;
constexpr std::uint16_t kHealthEvent   = 0x8001U;
constexpr std::uint16_t kPerception    = 0x0042U; ///< Client with the permission to report
constexpr std::uint16_t kInfotainment  = 0x0077U; ///< Client with a key, without a permission
constexpr std::size_t   kTrailerBytes  = 4U + kHseMacLengthBytes;

/// SOME/IP notifications. The queue takes the place of the socket.
class SomeIpAdapter final : public NetworkAdapter {
public:
    VoidResult Init() noexcept override { return VoidResult::Ok(); }

    VoidResult Receive(WireFrame& frame) noexcept override {
        if (frames_.empty()) {
            return VoidResult::Err(ErrorCode::kTimeout);
        }
        frame = frames_.front();
        frames_.pop_front();
        return VoidResult::Ok();
    }

    VoidResult Deserialise(WireFrame const& frame, SoaEvent& event) noexcept override {
        if (frame.length < (kSomeIpHeaderBytes + kTrailerBytes)) {
            return VoidResult::Err(ErrorCode::kInvalidArgument);
        }
        std::size_t const payload = frame.length - kSomeIpHeaderBytes - kTrailerBytes;
        if ((Get32(frame, 4U) != (frame.length - 8U)) || (payload > 255U) ||
            (frame.data[12U] != 1U) || (frame.data[13U] != 1U) ||
            (frame.data[14U] != kSomeIpMsgNotification) || (frame.data[15U] != 0U)) {
            return VoidResult::Err(ErrorCode::kInvalidArgument);
        }
        event.serviceId  = Get16(frame, 0U);
        event.eventId    = Get16(frame, 2U);
        event.sessionId  = Get16(frame, 10U);
        event.payloadLen = static_cast<std::uint8_t>(payload);
        std::memcpy(event.payload, &frame.data[kSomeIpHeaderBytes], payload);
        return VoidResult::Ok();
    }

    VoidResult Serialise(SoaEvent const& event, WireFrame& frame) noexcept override {
        frame.length = static_cast<std::uint16_t>(kSomeIpHeaderBytes + event.payloadLen + kTrailerBytes);
        Put16(frame, 0U, event.serviceId);
        Put16(frame, 2U, event.eventId);
        Put32(frame, 4U, frame.length - 8U);
        Put16(frame, 10U, static_cast<std::uint16_t>(event.sessionId));
        frame.data[12U] = 1U;
        frame.data[13U] = 1U;
        frame.data[14U] = kSomeIpMsgNotification;
        frame.data[15U] = 0U;
        std::memcpy(&frame.data[kSomeIpHeaderBytes], event.payload, event.payloadLen);
        return VoidResult::Ok();
    }

    VoidResult Transmit(WireFrame const& frame) noexcept override {
        frames_.push_back(frame);
        return VoidResult::Ok();
    }

    char const* ProtocolName() const noexcept override { return "SOME/IP"; }

    static std::uint16_t Get16(WireFrame const& frame, std::size_t offset) noexcept {
        std::uint16_t value = 0U;
        std::memcpy(&value, &frame.data[offset], sizeof(value));
        return Be16ToHost(value);
    }
    static std::uint32_t Get32(WireFrame const& frame, std::size_t offset) noexcept {
        std::uint32_t value = 0U;
        std::memcpy(&value, &frame.data[offset], sizeof(value));
        return Be32ToHost(value);
    }
    static void Put16(WireFrame& frame, std::size_t offset, std::uint16_t value) noexcept {
        value = HostToBe16(value);
        std::memcpy(&frame.data[offset], &value, sizeof(value));
    }
    static void Put32(WireFrame& frame, std::size_t offset, std::uint32_t value) noexcept {
        value = HostToBe32(value);
        std::memcpy(&frame.data[offset], &value, sizeof(value));
    }

private:
    std::deque<WireFrame> frames_{};
};

class ReceiveChainTest : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_TRUE(network_.Init().ok);
        ASSERT_TRUE(limiter_.Init().ok);
        ASSERT_TRUE(hse_.Init().ok);
        ASSERT_TRUE(access_.Init().ok);
        ASSERT_TRUE(access_.AddPolicy({ kPerception, kSensorService, kHealthEvent, 0U, AccessAction::kWrite }).ok);
        ASSERT_TRUE(manager_.Init().ok);
        ASSERT_TRUE(bridge_.Init().ok);
        ASSERT_TRUE(arbitrator_.Init(0U).ok);
        SetGlobalArbitrator(&arbitrator_);
        ASSERT_TRUE(manager_.Subscribe(kSensorService, kHealthEvent, &SoaArbitratorEventHandler).ok);
    }

    void TearDown() override { SetGlobalArbitrator(nullptr); }

    /// A frame of a client that holds the key.
    WireFrame Report(std::uint16_t client, SensorDomain domain, SensorHealth health) {
        SoaEvent event{};
        event.serviceId   = kSensorService;
        event.eventId     = kHealthEvent;
        event.sessionId   = ++session_;
        event.payloadLen  = 12U;
        event.payload[0U] = static_cast<std::uint8_t>(domain);
        event.payload[1U] = static_cast<std::uint8_t>(health);
        WireFrame frame{};
        EXPECT_TRUE(network_.Serialise(event, frame).ok);
        SomeIpAdapter::Put16(frame, 8U, client);
        SomeIpAdapter::Put32(frame, frame.length - kTrailerBytes, session_);
        Sign(frame);
        return frame;
    }

    void Sign(WireFrame& frame) {
        std::uint16_t const authenticated = static_cast<std::uint16_t>(frame.length - kHseMacLengthBytes);
        HseMacBuffer mac{};
        EXPECT_TRUE(hse_.GenerateMac(frame.data.data(), authenticated, HseKeySlot::kSecOcSymmetricKey, mac).ok);
        std::memcpy(&frame.data[authenticated], mac.bytes.data(), mac.bytes.size());
    }

    VoidResult CheckMac(WireFrame const& frame) {
        std::uint16_t const authenticated = static_cast<std::uint16_t>(frame.length - kHseMacLengthBytes);
        HseMacBuffer mac{};
        std::memcpy(mac.bytes.data(), &frame.data[authenticated], mac.bytes.size());
        return hse_.VerifyMac(frame.data.data(), authenticated, HseKeySlot::kSecOcSymmetricKey, mac);
    }

    /// The counter of a client only moves forward. It is read after the check of the MAC.
    VoidResult CheckFreshness(std::uint16_t client, WireFrame const& frame) {
        std::uint32_t const value = SomeIpAdapter::Get32(frame, frame.length - kTrailerBytes);
        std::uint32_t&      last  = (client == kPerception) ? lastPerception_ : lastOther_;
        if (value <= last) {
            return VoidResult::Err(ErrorCode::kChecksumMismatch);
        }
        last = value;
        return VoidResult::Ok();
    }

    /// The network receive thread: one frame through all checks.
    VoidResult ReceiveOne() {
        WireFrame  frame{};
        SoaEvent   event{};
        VoidResult result = network_.Receive(frame);
        std::uint16_t const client = SomeIpAdapter::Get16(frame, 8U);
        if (result.ok) { result = limiter_.Admit(client); }
        if (result.ok) { result = network_.Deserialise(frame, event); }
        if (result.ok) { result = CheckMac(frame); }
        if (result.ok) { result = CheckFreshness(client, frame); }
        if (result.ok) { result = access_.Authorise(client, event.serviceId, event.eventId, AccessAction::kWrite); }
        if (result.ok) { result = manager_.PublishEvent(event); }
        return result;
    }

    VoidResult Process(WireFrame const& frame) {
        EXPECT_TRUE(network_.Transmit(frame).ok);
        return ReceiveOne();
    }

    /// One cycle of the main safety loop.
    void SafetyCycle() {
        manager_.ProcessEvents();
        EXPECT_TRUE(arbitrator_.Arbitrate().ok);
    }

    /// The Cortex-M7: the next command, checked with E2E Profile 5.
    bool NextCommand(SafeStateCommand& command) {
        if (ring_->tail == ring_->head) {
            return false;
        }
        IpcSlot const& slot = ring_->slots[ring_->tail];
        EXPECT_TRUE(IpcBridge::VerifyE2e(slot, counter_).ok);
        EXPECT_EQ(slot.payloadLen, sizeof(command));
        std::memcpy(&command, slot.payload, sizeof(command));
        ring_->tail = (ring_->tail + 1U) & kIpcRingSlotMask;
        ++counter_;
        return true;
    }

    /// Time for new tokens in the rate limiter. The sensors have sent their heartbeats.
    void Wait() {
        clock_.Advance(10);
        limiter_.RefillAll();
        for (std::uint8_t domain = 0U; domain < kNumSensorDomains; ++domain) {
            EXPECT_TRUE(arbitrator_.RecordHeartbeat(static_cast<SensorDomain>(domain)).ok);
        }
    }

    ManualClock                    clock_{};
    SomeIpAdapter                  network_{};
    RateLimiter                    limiter_{};
    HseSharedMemory                memory_{};
    HseModel                       model_{ memory_ };
    HseAdapter                     hse_{ model_, &memory_, kHseModelBus, kHseModelIds };
    IamSecurityController          access_{};
    SoaServiceManager              manager_{};
    std::unique_ptr<IpcRingBuffer> ring_{ new IpcRingBuffer() };
    IpcBridge                      bridge_{ ring_.get() };
    SafetyArbitrator               arbitrator_{ &bridge_ };
    std::uint32_t                  session_{ 0U };
    std::uint32_t                  lastPerception_{ 0U };
    std::uint32_t                  lastOther_{ 0U };
    std::uint8_t                   counter_{ 0U };
    SafeStateCommand               command_{};
};

} // namespace

TEST_F(ReceiveChainTest, ASensorFaultOnTheNetworkBecomesACommandForTheCortexM7) {
    ASSERT_TRUE(Process(Report(kPerception, SensorDomain::kLidar, SensorHealth::kFailed)).ok);
    SafetyCycle();
    ASSERT_TRUE(NextCommand(command_));
    EXPECT_EQ(command_.magic, kArbitratorMagic);
    EXPECT_EQ(command_.state, SafeState::kRadarCameraFallback);
    EXPECT_EQ(command_.faultBitmask, 0x01U);
    EXPECT_FLOAT_EQ(command_.maxSpeedKph, 100.0F);

    // LiDAR and radar together: minimal risk condition.
    ASSERT_TRUE(Process(Report(kPerception, SensorDomain::kRadar, SensorHealth::kFailed)).ok);
    SafetyCycle();
    ASSERT_TRUE(NextCommand(command_));
    EXPECT_EQ(command_.state, SafeState::kMinimalRiskCondition);
    EXPECT_FLOAT_EQ(command_.maxSpeedKph, kMrcMaxSpeedKph);

    // Both sensors have recovered.
    ASSERT_TRUE(Process(Report(kPerception, SensorDomain::kLidar, SensorHealth::kNominal)).ok);
    ASSERT_TRUE(Process(Report(kPerception, SensorDomain::kRadar, SensorHealth::kNominal)).ok);
    SafetyCycle();
    ASSERT_TRUE(NextCommand(command_));
    EXPECT_EQ(command_.state, SafeState::kFullOperation);
    EXPECT_FALSE(NextCommand(command_));
}

TEST_F(ReceiveChainTest, AFrameWithOneChangedByteIsRefused) {
    WireFrame frame = Report(kPerception, SensorDomain::kLidar, SensorHealth::kFailed);
    for (std::size_t i = 0U; i < frame.length; ++i) {
        frame.data[i] ^= 0x01U;
        EXPECT_FALSE(Process(frame).ok) << "byte " << i;
        frame.data[i] ^= 0x01U;
        Wait();
        SafetyCycle();
    }
    EXPECT_FALSE(NextCommand(command_));
    EXPECT_TRUE(Process(frame).ok);
}

TEST_F(ReceiveChainTest, AFrameOfAnyOtherLengthIsRefused) {
    WireFrame const frame = Report(kPerception, SensorDomain::kLidar, SensorHealth::kFailed);
    for (std::uint16_t length = 0U; length <= kMaxWireFrameBytes; ++length) {
        WireFrame other = frame;
        other.length = length;
        EXPECT_EQ(Process(other).ok, length == frame.length) << "length " << length;
        Wait();
    }
}

TEST_F(ReceiveChainTest, ARepeatedFrameIsRefused) {
    WireFrame const failed  = Report(kPerception, SensorDomain::kLidar, SensorHealth::kFailed);
    WireFrame const nominal = Report(kPerception, SensorDomain::kLidar, SensorHealth::kNominal);
    ASSERT_TRUE(Process(failed).ok);
    ASSERT_TRUE(Process(nominal).ok);
    EXPECT_EQ(Process(failed).error, ErrorCode::kChecksumMismatch);
    EXPECT_EQ(Process(nominal).error, ErrorCode::kChecksumMismatch);
    SafetyCycle();
    EXPECT_EQ(arbitrator_.GetCurrentState(), SafeState::kFullOperation);
}

TEST_F(ReceiveChainTest, AClientWithoutPermissionIsRefusedAndRecorded) {
    EXPECT_EQ(Process(Report(kInfotainment, SensorDomain::kLidar, SensorHealth::kFailed)).error,
              ErrorCode::kUnauthorized);
    SafetyCycle();
    EXPECT_EQ(arbitrator_.GetCurrentState(), SafeState::kFullOperation);

    std::array<AuditEntry, 4U> log{};
    ASSERT_EQ(access_.DrainAuditLog(log.data(), 4U), 1U);
    EXPECT_EQ(log[0U].principalId, kInfotainment);
    EXPECT_EQ(log[0U].serviceId, kSensorService);
    EXPECT_EQ(log[0U].methodId, kHealthEvent);
    EXPECT_EQ(log[0U].result, AuditResult::kDenied);
}

TEST_F(ReceiveChainTest, AFloodDoesNotDelayTheReportOfAnotherClient) {
    WireFrame forged = Report(kInfotainment, SensorDomain::kLidar, SensorHealth::kFailed);
    forged.data[forged.length - 1U] ^= 0x01U;
    WireFrame const report = Report(kPerception, SensorDomain::kLidar, SensorHealth::kFailed);

    model_.requests = 0U;
    std::uint32_t dropped = 0U;
    for (std::uint32_t i = 0U; i < 1000U; ++i) {
        VoidResult const result = Process(forged);
        EXPECT_FALSE(result.ok);
        dropped += (result.error == ErrorCode::kQueueFull) ? 1U : 0U;
    }
    // The bucket holds 20 tokens: only so many frames reach the HSE.
    EXPECT_EQ(model_.requests, static_cast<std::uint32_t>(kBurstCapacity));
    EXPECT_EQ(dropped, 980U);

    EXPECT_TRUE(Process(report).ok);
    SafetyCycle();
    ASSERT_TRUE(NextCommand(command_));
    EXPECT_EQ(command_.state, SafeState::kRadarCameraFallback);
}

TEST_F(ReceiveChainTest, AnImpossibleReportOfAnAuthorisedClientChangesNothing) {
    EXPECT_TRUE(Process(Report(kPerception, SensorDomain::kInvalid, SensorHealth::kFailed)).ok);
    EXPECT_TRUE(Process(Report(kPerception, SensorDomain::kLidar, static_cast<SensorHealth>(9U))).ok);
    SafetyCycle();
    EXPECT_EQ(arbitrator_.GetCurrentState(), SafeState::kFullOperation);
    EXPECT_FALSE(NextCommand(command_));
}

TEST_F(ReceiveChainTest, WithoutAnAnswerOfTheHseNoFrameIsAccepted) {
    WireFrame const report = Report(kPerception, SensorDomain::kLidar, SensorHealth::kFailed);
    model_.silent = true;
    EXPECT_EQ(Process(report).error, ErrorCode::kTimeout);
    SafetyCycle();
    EXPECT_FALSE(NextCommand(command_));
}
