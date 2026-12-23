// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_hse_adapter.cpp
 * @brief       Tests of the HSE client against a simulated messaging unit. The
 *              simulation reads the service descriptor from the shared memory, as
 *              the HSE does, and answers through the receive register.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, POSIX, UN R155, ISO/SAE 21434
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#include <gtest/gtest.h>
#include <cstring>

#include "HseAdapter.hpp"
#include "test_clock.hpp"

using namespace norxs::soa;

namespace {

constexpr std::uint32_t kBus     = 0x34000000U;
constexpr std::uint32_t kChannel = 1U << kHseServiceChannel;
// Example identifiers. The values of the target come from the HSE firmware package.
constexpr HseFirmwareIds kIds{ 0xC1U, 0xD1U };

/// Simulated HSE behind the messaging unit.
class SimulatedHse final : public HseMuPort {
public:
    explicit SimulatedHse(HseSharedMemory& mem) : mem_(mem) {}

    std::uint32_t Read(std::uintptr_t offset) noexcept override {
        if (offset == kMuFsr) { return status | (busy ? kChannel : 0U); }
        if (offset == kMuTsr) { return full ? 0U : kChannel; }
        if (offset == kMuRsr) { return pending ? kChannel : 0U; }
        if (offset == kMuRr0 + 4U * kHseServiceChannel) {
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
        pending = true;
    }

    std::uint32_t status{ kHseStatusInitOk | kHseStatusRngInitOk };
    std::uint32_t answer{ 0U };
    std::uint32_t forced{ 0U };
    std::uint32_t lastAddress{ 0U };
    std::uint32_t requests{ 0U };
    std::uint32_t randomLength{ 0U };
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
        return reinterpret_cast<std::uint8_t*>(&mem_) + (a - kBus);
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
        EXPECT_EQ(mem_.descriptor[12U], kIds.macAlgorithmCmac);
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
        EXPECT_EQ(mem_.descriptor[10U], kIds.directionVerify);
        return (std::memcmp(At(52U), tag, sizeof(tag)) == 0) ? 0x55A5AA33U : 0x55A5A164U;
    }

    HseSharedMemory& mem_;
};

class HseAdapterTest : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_TRUE(hse_.Init().ok);
        for (std::size_t i = 0U; i < sizeof(message_); ++i) {
            message_[i] = static_cast<std::uint8_t>(i * 7U);
        }
    }

    HseSharedMemory mem_{};
    SimulatedHse    mu_{ mem_ };
    HseAdapter      hse_{ mu_, &mem_, kBus, kIds };
    std::uint8_t    message_[40U]{};
    HseMacBuffer    mac_{};
    HseKeySlot      key_{ HseKeySlot::kSecOcSymmetricKey };
};

} // namespace

TEST_F(HseAdapterTest, GeneratedMacIsAccepted) {
    ASSERT_TRUE(hse_.GenerateMac(message_, sizeof(message_), key_, mac_).ok);
    EXPECT_NE(mac_.bytes, HseMacBuffer{}.bytes);
    EXPECT_TRUE(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).ok);
    EXPECT_EQ(mu_.lastAddress, kBus);
}

TEST_F(HseAdapterTest, EveryChangedByteIsRejected) {
    ASSERT_TRUE(hse_.GenerateMac(message_, sizeof(message_), key_, mac_).ok);
    for (std::uint8_t& b : message_) {
        b ^= 0x01U;
        EXPECT_EQ(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).error,
                  ErrorCode::kChecksumMismatch);
        b ^= 0x01U;
    }
    for (std::uint8_t& b : mac_.bytes) {
        b ^= 0x80U;
        EXPECT_EQ(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).error,
                  ErrorCode::kChecksumMismatch);
        b ^= 0x80U;
    }
}

TEST_F(HseAdapterTest, NoAnswerIsNotSuccess) {
    mu_.silent = true;
    EXPECT_EQ(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).error,
              ErrorCode::kTimeout);
    mac_.bytes.fill(0xEEU);
    EXPECT_EQ(hse_.GenerateMac(message_, sizeof(message_), key_, mac_).error,
              ErrorCode::kTimeout);
    EXPECT_EQ(mac_.bytes, HseMacBuffer{}.bytes);
}

TEST_F(HseAdapterTest, LateAnswerIsNotTakenForTheNextRequest) {
    mu_.silent = true;
    EXPECT_FALSE(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).ok);
    // The answer to the first request arrives after the timeout: "success".
    mu_.answer  = 0x55A5AA33U;
    mu_.pending = true;
    mu_.silent  = false;
    mac_.bytes.fill(0xAAU);
    EXPECT_EQ(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).error,
              ErrorCode::kChecksumMismatch);
}

TEST_F(HseAdapterTest, BusyChannelIsLeftAlone) {
    mem_.descriptor.fill(0x77U);
    mu_.busy = true;
    EXPECT_EQ(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).error,
              ErrorCode::kQueueFull);
    EXPECT_EQ(mu_.requests, 0U);
    EXPECT_EQ(mem_.descriptor[0U], 0x77U);
}

TEST_F(HseAdapterTest, EachSignOfAnOpenRequestIsEnough) {
    std::uint8_t out[8U]{};
    for (bool SimulatedHse::*const sign :
         { &SimulatedHse::busy, &SimulatedHse::full, &SimulatedHse::stuck }) {
        mem_.descriptor.fill(0x77U);
        mu_.*sign   = true;
        mu_.pending = mu_.stuck;
        EXPECT_EQ(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).error,
                  ErrorCode::kQueueFull);
        mac_.bytes.fill(0xEEU);
        EXPECT_EQ(hse_.GenerateMac(message_, sizeof(message_), key_, mac_).error,
                  ErrorCode::kQueueFull);
        EXPECT_EQ(mac_.bytes, HseMacBuffer{}.bytes);
        EXPECT_EQ(hse_.GenerateRandom(out, sizeof(out)).error, ErrorCode::kQueueFull);
        EXPECT_EQ(mu_.requests, 0U);
        EXPECT_EQ(mem_.descriptor[0U], 0x77U);
        mu_.*sign   = false;
        mu_.pending = false;
        EXPECT_TRUE(hse_.GenerateMac(message_, sizeof(message_), key_, mac_).ok);
        mu_.requests = 0U;
    }
}

TEST_F(HseAdapterTest, AMacOfAnotherLengthIsNotUsed) {
    mu_.wrongLength = true;
    EXPECT_EQ(hse_.GenerateMac(message_, sizeof(message_), key_, mac_).error,
              ErrorCode::kE2eViolation);
    EXPECT_EQ(mac_.bytes, HseMacBuffer{}.bytes);
}

TEST_F(HseAdapterTest, NoRandomNumberWithoutAnAnswer) {
    std::uint8_t out[8U]{};
    mem_.output.fill(0x99U);
    mu_.forced = 0xA5AA5317U;
    EXPECT_EQ(hse_.GenerateRandom(out, sizeof(out)).error, ErrorCode::kE2eViolation);
    EXPECT_EQ(out[0U], 0U);
    EXPECT_EQ(mem_.output[0U], 0U);
}

TEST_F(HseAdapterTest, TheWaitEndsAlsoIfTheClockStandsStillOrFails) {
    ManualClock clock;
    mu_.silent = true;
    EXPECT_EQ(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).error,
              ErrorCode::kTimeout);
    clock.SetFailing(true);
    EXPECT_EQ(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).error,
              ErrorCode::kTimeout);
    EXPECT_EQ(mu_.requests, 2U);
}

TEST_F(HseAdapterTest, OtherResponseCodesAreErrors) {
    // 0 is the reset value of the register, the others are key and address errors.
    for (std::uint32_t const code : { 1U, 0x00000033U, 0xA5AA5317U, 0x55A5A26AU }) {
        mu_.forced = code;
        EXPECT_EQ(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).error,
                  ErrorCode::kE2eViolation);
    }
}

TEST_F(HseAdapterTest, InputIsChecked) {
    static std::uint8_t big[kHseMaxInputBytes + 1U]{};
    EXPECT_EQ(hse_.VerifyMac(nullptr, 4U, key_, mac_).error, ErrorCode::kNullPointer);
    EXPECT_EQ(hse_.VerifyMac(message_, 0U, key_, mac_).error, ErrorCode::kInvalidArgument);
    EXPECT_EQ(hse_.GenerateMac(big, sizeof(big), key_, mac_).error,
              ErrorCode::kInvalidArgument);
    EXPECT_TRUE(hse_.GenerateMac(big, kHseMaxInputBytes, key_, mac_).ok);
    EXPECT_EQ(mu_.requests, 1U);
}

TEST_F(HseAdapterTest, RandomNumbers) {
    std::uint8_t out[kHseMaxRandomBytes]{};
    EXPECT_TRUE(hse_.GenerateRandom(out, 8U).ok);
    EXPECT_EQ(mu_.randomLength, kHseMinRandomBytes);
    EXPECT_EQ(out[7U], 8U);
    EXPECT_EQ(out[8U], 0U);
    EXPECT_EQ(mem_.output[0U], 0U);  // not left in the shared memory
    EXPECT_TRUE(hse_.GenerateRandom(out, kHseMaxRandomBytes).ok);
    EXPECT_EQ(out[63U], 64U);

    EXPECT_FALSE(hse_.GenerateRandom(nullptr, 8U).ok);
    EXPECT_FALSE(hse_.GenerateRandom(out, 0U).ok);
    EXPECT_FALSE(hse_.GenerateRandom(out, kHseMaxRandomBytes + 1U).ok);
    mu_.status = kHseStatusInitOk;  // random number generator not ready
    EXPECT_FALSE(hse_.GenerateRandom(out, 8U).ok);
}

TEST(HseAdapterInit, RequiresTheFirmware) {
    HseSharedMemory mem{};
    SimulatedHse    mu{ mem };
    HseMacBuffer    mac{};
    std::uint8_t    byte = 0U;
    HseAdapter      hse{ mu, &mem, kBus, kIds };

    EXPECT_FALSE(hse.IsReady());
    EXPECT_EQ(hse.VerifyMac(&byte, 1U, HseKeySlot::kSecOcSymmetricKey, mac).error,
              ErrorCode::kNotInitialized);
    EXPECT_EQ(hse.GenerateRandom(&byte, 1U).error, ErrorCode::kNotInitialized);
    mu.status = 0U;
    EXPECT_EQ(hse.Init().error, ErrorCode::kTimeout);
    mu.status = kHseStatusInitOk;
    EXPECT_TRUE(hse.Init().ok);
    EXPECT_TRUE(hse.IsReady());
    EXPECT_EQ(hse.Init().error, ErrorCode::kAlreadyRegistered);

    HseAdapter none{ mu, nullptr, kBus, kIds };
    EXPECT_EQ(none.Init().error, ErrorCode::kNullPointer);
}

TEST(HseMuMmioTest, AccessesTheRegisterAtTheOffset) {
    alignas(4) std::uint32_t block[4U]{ 1U, 2U, 3U, 4U };
    HseMuMmio mmio{ reinterpret_cast<std::uintptr_t>(block) };
    EXPECT_EQ(mmio.Read(8U), 3U);
    mmio.Write(12U, 9U);
    EXPECT_EQ(block[3U], 9U);
}
