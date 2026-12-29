// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_hse_adapter.cpp
 * @brief       Tests of the HSE client with the model of the messaging unit in
 *              hse_model.hpp.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, POSIX, UN R155, ISO/SAE 21434
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#include <gtest/gtest.h>
#include <array>

#include "HseAdapter.hpp"
#include "hse_model.hpp"
#include "test_clock.hpp"

using namespace norxs::soa;

namespace {

class HseAdapterTest : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_TRUE(hse_.Init().ok);
        for (std::size_t i = 0U; i < sizeof(message_); ++i) {
            message_[i] = static_cast<std::uint8_t>(i * 7U);
        }
    }

    HseSharedMemory mem_{};
    HseModel        mu_{ mem_ };
    HseAdapter      hse_{ mu_, &mem_, kHseModelBus, kHseModelIds };
    std::uint8_t    message_[40U]{};
    HseMacBuffer    mac_{};
    HseKeySlot      key_{ HseKeySlot::kSecOcSymmetricKey };
};

} // namespace

TEST_F(HseAdapterTest, GeneratedMacIsAccepted) {
    ASSERT_TRUE(hse_.GenerateMac(message_, sizeof(message_), key_, mac_).ok);
    EXPECT_NE(mac_.bytes, HseMacBuffer{}.bytes);
    EXPECT_TRUE(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).ok);
    EXPECT_EQ(mu_.lastAddress, kHseModelBus);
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
    for (bool HseModel::*const sign :
         { &HseModel::busy, &HseModel::full, &HseModel::stuck }) {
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
    out[0U] = 0xEEU;
    mem_.output.fill(0x99U);
    mu_.forced = 0xA5AA5317U;
    EXPECT_EQ(hse_.GenerateRandom(out, sizeof(out)).error, ErrorCode::kE2eViolation);
    EXPECT_EQ(out[0U], 0xEEU);
    EXPECT_EQ(mem_.output[0U], 0U);
}

TEST_F(HseAdapterTest, AnAnswerWithinTheTimeLimitIsUsed) {
    ManualClock clock;
    mu_.answerAfter = 100U;
    clock.AdvanceAfter(50U, 5);  // the limit is 5 ms, it is reached and not exceeded
    ASSERT_TRUE(hse_.GenerateMac(message_, sizeof(message_), key_, mac_).ok);
    EXPECT_EQ(mu_.polls, 100U);
}

TEST_F(HseAdapterTest, TheWaitEndsWithTheTimeLimit) {
    ManualClock clock;
    mu_.answerAfter = 100U;
    clock.AdvanceAfter(50U, 6);
    EXPECT_EQ(hse_.VerifyMac(message_, sizeof(message_), key_, mac_).error, ErrorCode::kTimeout);
    EXPECT_LT(mu_.polls, 100U);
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
    std::array<std::uint8_t, kHseMaxInputBytes + 1U> const big{};
    EXPECT_EQ(hse_.VerifyMac(nullptr, 4U, key_, mac_).error, ErrorCode::kNullPointer);
    EXPECT_EQ(hse_.VerifyMac(message_, 0U, key_, mac_).error, ErrorCode::kInvalidArgument);
    EXPECT_EQ(hse_.GenerateMac(big.data(), big.size(), key_, mac_).error,
              ErrorCode::kInvalidArgument);
    EXPECT_TRUE(hse_.GenerateMac(big.data(), kHseMaxInputBytes, key_, mac_).ok);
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
    HseModel        mu{ mem };
    HseMacBuffer    mac{};
    std::uint8_t    byte = 0U;
    HseAdapter      hse{ mu, &mem, kHseModelBus, kHseModelIds };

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

    HseAdapter none{ mu, nullptr, kHseModelBus, kHseModelIds };
    EXPECT_EQ(none.Init().error, ErrorCode::kNullPointer);

    // With this direction the HSE would confirm every MAC.
    HseAdapter wrong{ mu, &mem, kHseModelBus, HseFirmwareIds{ 0xC1U, kHseDirectionGenerate } };
    EXPECT_EQ(wrong.Init().error, ErrorCode::kInvalidArgument);
    EXPECT_FALSE(wrong.IsReady());
}

TEST(HseMuMmioTest, AccessesTheRegisterAtTheOffset) {
    alignas(4) std::uint32_t block[4U]{ 1U, 2U, 3U, 4U };
    HseMuMmio mmio{ reinterpret_cast<std::uintptr_t>(block) };
    EXPECT_EQ(mmio.Read(8U), 3U);
    mmio.Write(12U, 9U);
    EXPECT_EQ(block[3U], 9U);
}
