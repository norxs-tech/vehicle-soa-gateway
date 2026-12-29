// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        hse_model.hpp
 * @brief       Model of the HSE for the tests. It reads the service descriptor from the
 *              shared memory, as the HSE does, and answers through the receive register
 *              of the messaging unit.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, UN R155, ISO/SAE 21434
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_SOA_HSE_MODEL_HPP
#define NORXS_SOA_HSE_MODEL_HPP

#include <gtest/gtest.h>
#include <cstdint>
#include <cstring>

#include "HseAdapter.hpp"

namespace norxs {
namespace soa {

constexpr std::uint32_t kHseModelBus     = 0x34000000U; ///< Address of the shared memory on the bus
constexpr std::uint32_t kHseModelChannel = 1U << kHseServiceChannel;
/// Example identifiers. The values of the target come from the HSE firmware package.
constexpr HseFirmwareIds kHseModelIds{ 0xC1U, 0xD1U };

/// The HSE behind the messaging unit.
class HseModel final : public HseMuPort {
public:
    explicit HseModel(HseSharedMemory& mem) : mem_(mem) {}

    std::uint32_t Read(std::uintptr_t offset) noexcept override {
        if (offset == kMuFsr) { return status | (busy ? kHseModelChannel : 0U); }
        if (offset == kMuTsr) { return full ? 0U : kHseModelChannel; }
        if (offset == kMuRsr) {
            ++polls;
            if (polls == answerAfter) { pending = true; }
            return pending ? kHseModelChannel : 0U;
        }
        if (offset == kMuRr0 + 4U * kHseServiceChannel) {
            EXPECT_TRUE(pending) << "The receive register is empty";
            pending = stuck;
            return answer;
        }
        return 0U;
    }

    void Write(std::uintptr_t offset, std::uint32_t value) noexcept override {
        ASSERT_EQ(offset, kMuTr0 + 4U * kHseServiceChannel);
        ++requests;
        lastAddress = value;
        if (silent) { return; }
        answer  = (forced != 0U) ? forced : Serve();
        pending = (answerAfter == 0U);
        polls   = 0U;
    }

    std::uint32_t status{ kHseStatusInitOk | kHseStatusRngInitOk };
    std::uint32_t answer{ 0U };
    std::uint32_t forced{ 0U };
    std::uint32_t lastAddress{ 0U };
    std::uint32_t requests{ 0U };
    std::uint32_t randomLength{ 0U };
    std::uint32_t polls{ 0U };       ///< Readings of the receive status
    std::uint32_t answerAfter{ 0U }; ///< The answer comes with this reading, 0: at once
    bool busy{ false };
    bool full{ false };   ///< The transmit register still holds a request
    bool stuck{ false };  ///< The receive register cannot be emptied
    bool wrongLength{ false };
    bool pending{ false };
    bool silent{ false };

private:
    std::uint32_t Get32(std::size_t offset) const {
        std::uint32_t v = 0U;
        std::memcpy(&v, &mem_.descriptor[offset], sizeof(v));
        return v;
    }
    std::uint8_t* At(std::size_t offset) const {
        std::uint64_t a = 0U;
        std::memcpy(&a, &mem_.descriptor[offset], sizeof(a));
        return reinterpret_cast<std::uint8_t*>(&mem_) + (a - kHseModelBus);
    }

    // Stand-in for the CMAC: depends on key, length and every input byte.
    void Tag(std::uint8_t (&tag)[kHseMacLengthBytes]) const {
        std::uint32_t h = 0x811C9DC5U ^ Get32(28U) ^ Get32(32U);
        std::uint8_t const* const in = At(36U);
        for (std::uint32_t i = 0U; i < Get32(32U); ++i) { h = (h ^ in[i]) * 16777619U; }
        for (std::uint8_t& b : tag) {
            h = (h ^ 0x5AU) * 16777619U;
            b = static_cast<std::uint8_t>(h >> 24U);
        }
    }

    std::uint32_t Serve() {
        if (Get32(0U) == static_cast<std::uint32_t>(HseServiceId::kRandomNumber)) {
            randomLength = Get32(12U);
            for (std::uint32_t i = 0U; i < randomLength; ++i) {
                At(16U)[i] = static_cast<std::uint8_t>(i + 1U);
            }
            return 0x55A5AA33U;
        }
        EXPECT_EQ(Get32(0U), 0x00A50201U);
        EXPECT_EQ(mem_.descriptor[12U], kHseModelIds.macAlgorithmCmac);
        EXPECT_EQ(mem_.descriptor[16U], 0x10U);
        std::uint8_t tag[kHseMacLengthBytes];
        Tag(tag);
        std::uint32_t length = 0U;
        std::memcpy(&length, At(44U), sizeof(length));
        EXPECT_EQ(length, 16U);
        if (mem_.descriptor[10U] == 1U) {
            std::memcpy(At(52U), tag, sizeof(tag));
            if (wrongLength) { At(44U)[0U] = 8U; }
            return 0x55A5AA33U;
        }
        EXPECT_EQ(mem_.descriptor[10U], kHseModelIds.directionVerify);
        return (std::memcmp(At(52U), tag, sizeof(tag)) == 0) ? 0x55A5AA33U : 0x55A5A164U;
    }

    HseSharedMemory& mem_;
};

} // namespace soa
} // namespace norxs

#endif // NORXS_SOA_HSE_MODEL_HPP
