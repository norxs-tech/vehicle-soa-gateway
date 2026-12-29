// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        fuzz_safety_path.cpp
 * @brief       libFuzzer target for the path from a sensor-health message to the command
 *              that the Cortex-M7 reads. The input is a list of operations: messages with
 *              any content, requests of an external monitor, arbitration cycles, a consumer
 *              that reads late, and writes of a foreign bus master into the shared memory.
 *              After every operation the properties below must hold.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, AUTOSAR E2E Profile 5
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "SafetyArbitrator.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <memory>

using namespace norxs::soa;

namespace {

void Require(bool condition) {
    if (!condition) {
        std::abort();
    }
}

std::uint8_t Value(SafeState state) {
    return static_cast<std::uint8_t>(state);
}

/// Least severe state that is allowed for a set of failed sensor domains.
std::uint8_t LowestStateFor(std::uint8_t faults) {
    if ((faults & 0x03U) == 0x03U) {
        return Value(SafeState::kMinimalRiskCondition); // LiDAR and radar
    }
    static constexpr SafeState kSingle[5U] = {
        SafeState::kRadarCameraFallback, SafeState::kLidarCameraFallback, SafeState::kLidarRadarFallback,
        SafeState::kDeadReckoningMode, SafeState::kReducedDynamics };
    std::uint8_t lowest = Value(SafeState::kFullOperation);
    for (std::uint8_t domain = 0U; domain < 5U; ++domain) {
        if (((faults >> domain) & 1U) != 0U) {
            lowest = std::max(lowest, Value(kSingle[domain]));
        }
    }
    return lowest;
}

class Input final {
public:
    Input(std::uint8_t const* data, std::size_t size) : data_(data), left_(size) {}

    bool Empty() const { return left_ == 0U; }

    std::uint8_t Byte() {
        if (left_ == 0U) {
            return 0U;
        }
        --left_;
        return *data_++;
    }

    void Copy(std::uint8_t* to, std::size_t size) {
        for (std::size_t i = 0U; i < size; ++i) {
            to[i] = Byte();
        }
    }

private:
    std::uint8_t const* data_;
    std::size_t         left_;
};

/// The gateway, the shared memory and a consumer that behaves like the one on the M7.
class Model final {
public:
    explicit Model(std::uint8_t mandatoryDomains)
        : ring_(new IpcRingBuffer()), bridge_(ring_.get()), arbitrator_(&bridge_) {
        Require(bridge_.Init().ok);
        Require(arbitrator_.Init(mandatoryDomains).ok);
    }

    void Message(Input& in) {
        SoaEvent event{};
        event.payloadLen = in.Byte();
        in.Copy(event.payload, std::min<std::size_t>(12U, sizeof(event.payload)));
        VoidResult const result = arbitrator_.IngestSoaEvent(event);
        bool const valid = (event.payloadLen >= 12U) &&
                           (event.payload[0] < kNumSensorDomains) && (event.payload[1] <= 3U);
        Require(result.ok == valid);
    }

    void Heartbeat(Input& in) {
        std::uint8_t const domain = in.Byte();
        VoidResult const   result = arbitrator_.RecordHeartbeat(static_cast<SensorDomain>(domain));
        Require(result.ok == (domain < kNumSensorDomains));
    }

    void MinimumState(Input& in) {
        std::uint8_t const state  = in.Byte();
        VoidResult const   result = arbitrator_.RequestMinimumState(static_cast<SafeState>(state));
        Require(result.ok == (state <= Value(SafeState::kMinimalRiskCondition)));
        if (result.ok) {
            minimum_ = state;
        }
    }

    /// Many changes of state in a row, so that the ring fills up and the counter wraps.
    void Changes(Input& in) {
        std::uint8_t const count = in.Byte();
        bool const         reads = (in.Byte() & 1U) != 0U;
        for (std::uint8_t i = 0U; i < count; ++i) {
            minimum_ = ((i & 1U) == 0U) ? Value(SafeState::kMinimalRiskCondition)
                                        : Value(SafeState::kReducedDynamics);
            Require(arbitrator_.RequestMinimumState(static_cast<SafeState>(minimum_)).ok);
            Cycle();
            if (reads) {
                Consume();
            }
        }
    }

    void IntegrityViolation() {
        Require(arbitrator_.ReportIntegrityViolation().ok);
        violation_ = true;
    }

    void Cycle() {
        VoidResult const   result = arbitrator_.Arbitrate();
        std::uint8_t const state  = Value(arbitrator_.GetCurrentState());
        Require(state <= Value(SafeState::kEmergencyStop));
        Require(state >= minimum_);
        Require(state >= LowestStateFor(arbitrator_.GetFaultBitmask()));
        Require((state == Value(SafeState::kEmergencyStop)) == violation_);

        SafeStateCommand command{};
        arbitrator_.GetLastCommand(command);
        if (arbitrator_.GetTransitionCount() > 0U) {
            Require(Value(command.state) == state);
            Require((command.maxSpeedKph >= 0.0F) && (command.maxSpeedKph <= 130.0F));
            Require((command.maxDecelMps2 > 0.0F) && (command.maxDecelMps2 <= kMaxLongitudinalDecelMps2));
        }
        // Without a reported error, the newest command in the ring is the current state.
        // Undelivered commands are reported in every cycle until they are in the ring.
        bool const delivered = result.ok || (result.error == ErrorCode::kTimeout);
        if (delivered && !damaged_ && (arbitrator_.GetTransitionCount() > 0U)) {
            Require(ring_->head < kIpcRingSlots);
            IpcSlot const& last = ring_->slots[(ring_->head - 1U) & kIpcRingSlotMask];
            Require(last.payload[4] == state);
        }
    }

    /// Reads every waiting command. No command is lost, repeated or changed.
    void Consume() {
        if (damaged_) {
            return;
        }
        while (tail_ != ring_->head) {
            Require(ring_->head < kIpcRingSlots);
            IpcSlot const& slot = ring_->slots[tail_];
            Require(IpcBridge::VerifyE2e(slot, counter_).ok);
            Require(slot.payloadLen == 24U);
            counter_ = static_cast<std::uint8_t>(counter_ + 1U);
            tail_    = (tail_ + 1U) & kIpcRingSlotMask;
        }
        ring_->tail = tail_;
    }

    /// Another bus master writes into the shared memory. The ring has its own heap block,
    /// so that AddressSanitizer reports every access outside of it.
    void Damage(Input& in) {
        std::size_t const position =
            ((static_cast<std::size_t>(in.Byte()) << 8U) | in.Byte()) % sizeof(IpcRingBuffer);
        std::uint8_t const value = in.Byte();
        std::memcpy(reinterpret_cast<std::uint8_t*>(ring_.get()) + position, &value, 1U);
        damaged_ = true;
    }

private:
    std::unique_ptr<IpcRingBuffer> ring_;
    IpcBridge                      bridge_;
    SafetyArbitrator               arbitrator_;
    std::uint32_t                  tail_{ 0U };
    std::uint8_t                   counter_{ 0U };
    std::uint8_t                   minimum_{ 0U };
    bool                           violation_{ false };
    bool                           damaged_{ false };
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    Input in(data, size);
    Model model(in.Byte());
    while (!in.Empty()) {
        std::uint8_t const operation = in.Byte();
        if (operation < 80U) {
            model.Message(in);
        } else if (operation < 100U) {
            model.Heartbeat(in);
        } else if (operation < 130U) {
            model.MinimumState(in);
        } else if (operation < 220U) {
            model.Cycle();
        } else if (operation < 245U) {
            model.Consume();
        } else if (operation < 250U) {
            model.Changes(in);
        } else if (operation < 254U) {
            model.Damage(in);
        } else {
            model.IntegrityViolation();
        }
    }
    model.Cycle();
    model.Consume();
    return 0;
}
