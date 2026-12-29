// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        HseAdapter.hpp
 * @brief       Synchronous client for the Hardware Security Engine (HSE) of the NXP
 *              S32G: AES-CMAC generation and verification with a key that stays in
 *              the HSE, and random numbers.
 *
 *              Transport (register offsets, status bits, service identifiers and
 *              response codes as published in the NXP Linux driver
 *              drivers/crypto/hse, files hse-mu.c and hse-abi.h):
 *                1. A service descriptor is written to memory shared with the HSE.
 *                2. The bus address of the descriptor is written to the transmit
 *                   register of one messaging unit (MU) channel.
 *                3. The HSE sets the receive flag of the channel and returns one
 *                   response code.
 *
 *              Every call fails closed: only the success code of the HSE, received
 *              for this request, is reported as success. No answer, a stale answer
 *              or any other code is an error.
 *
 *              Input and output go through the shared memory block. The HSE never
 *              receives an address of the caller, and no virtual address is used as
 *              a bus address. An adapter has one channel and one block of memory:
 *              one thread uses it.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, POSIX, UN R155, ISO/SAE 21434
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#ifndef NORXS_SOA_HSEADAPTER_HPP
#define NORXS_SOA_HSEADAPTER_HPP

#include "SoaServiceManager.hpp"
#include <cstddef>
#include <cstdint>
#include <array>
#include <atomic>

namespace norxs {
namespace soa {

// ---------------------------------------------------------------------------
// Sizes and limits
// ---------------------------------------------------------------------------

static constexpr std::size_t   kHseDescriptorBytes = 256U;   ///< Descriptor slot
static constexpr std::size_t   kHseMaxInputBytes   = 1472U;  ///< One UDP payload
static constexpr std::uint8_t  kHseMacLengthBytes  = 16U;    ///< AES-CMAC tag
static constexpr std::uint32_t kHseMinRandomBytes  = 32U;    ///< Smallest HSE request
static constexpr std::uint8_t  kHseMaxRandomBytes  = 64U;    ///< Largest request here
static constexpr std::uint8_t  kHseNumChannels     = 16U;
static constexpr std::uint8_t  kHseServiceChannel  = 1U;     ///< Channel 0 is administrative
static constexpr std::uint32_t kHsePollTimeoutUs   = 5000U;

// ---------------------------------------------------------------------------
// Messaging unit registers (offsets from the MU base address)
// ---------------------------------------------------------------------------

static constexpr std::uintptr_t kHseMuBaseAddr = 0x40210000UL; ///< MU 0, host side

static constexpr std::uintptr_t kMuFsr = 0x104U; ///< Flag status: channel busy, HSE status
static constexpr std::uintptr_t kMuTsr = 0x124U; ///< Transmit status: register empty
static constexpr std::uintptr_t kMuRsr = 0x12CU; ///< Receive status: response pending
static constexpr std::uintptr_t kMuTr0 = 0x200U; ///< Transmit registers, 4 bytes each
static constexpr std::uintptr_t kMuRr0 = 0x280U; ///< Receive registers, 4 bytes each

static constexpr std::uint32_t kHseStatusRngInitOk = 1UL << (16U + 5U); ///< In kMuFsr
static constexpr std::uint32_t kHseStatusInitOk    = 1UL << (16U + 8U); ///< In kMuFsr

// ---------------------------------------------------------------------------
// Key handle: catalog (1 = NVM, 2 = RAM) << 16 | group << 8 | slot
// ---------------------------------------------------------------------------

enum class HseKeySlot : std::uint32_t {
    kSecOcSymmetricKey  = 0x00010001U, ///< NVM catalog, group 0, slot 1
    kInvalid            = 0xFFFFFFFFU
};

// ---------------------------------------------------------------------------
// Service identifiers and response codes
// ---------------------------------------------------------------------------

enum class HseServiceId : std::uint32_t {
    kMac          = 0x00A50201U,
    kRandomNumber = 0x00000300U
};

static constexpr std::uint8_t kHseCipherAes         = 0x10U; ///< Cipher identifier
static constexpr std::uint8_t kHseDirectionGenerate = 1U;    ///< MAC service direction
static constexpr std::uint8_t kHseRandomClassPtg3   = 2U;    ///< Prediction resistance

enum class HseResponse : std::uint32_t {
    kOk           = 0x55A5AA33U,
    kVerifyFailed = 0x55A5A164U
};

/**
 * @brief  Values of the HSE firmware interface that NXP publishes only with the
 *         firmware package. The integrator sets them from those header files.
 */
struct HseFirmwareIds {
    std::uint8_t macAlgorithmCmac; ///< MAC algorithm identifier of CMAC
    std::uint8_t directionVerify;  ///< Direction "verify" of the MAC service, never
                                   ///< kHseDirectionGenerate
};

// ---------------------------------------------------------------------------
// Memory shared with the HSE
// Place one instance in memory that is not cached, readable and writable by the
// HSE, and located below 4 GiB on the bus.
// ---------------------------------------------------------------------------

struct HseSharedMemory {
    std::array<std::uint8_t, kHseDescriptorBytes> descriptor;
    std::array<std::uint8_t, kHseMaxInputBytes>   input;
    std::array<std::uint8_t, kHseMaxRandomBytes>  output;
    std::uint32_t                                 tagLength;
};

static_assert(offsetof(HseSharedMemory, tagLength) % 4U == 0U,
              "The tag length must be aligned to 4 bytes");

struct HseMacBuffer {
    std::array<std::uint8_t, kHseMacLengthBytes> bytes{};
};

// ---------------------------------------------------------------------------
// Register access. The interface allows a model of the HSE in the unit tests.
// ---------------------------------------------------------------------------

class HseMuPort {
public:
    virtual std::uint32_t Read(std::uintptr_t offset) noexcept = 0;
    virtual void Write(std::uintptr_t offset, std::uint32_t value) noexcept = 0;

protected:
    HseMuPort() noexcept = default;
    ~HseMuPort() noexcept = default;
    HseMuPort(HseMuPort const&)            = default;
    HseMuPort& operator=(HseMuPort const&) = default;
};

/// Memory-mapped registers of the target.
class HseMuMmio final : public HseMuPort {
public:
    explicit HseMuMmio(std::uintptr_t base = kHseMuBaseAddr) noexcept : base_(base) {}
    std::uint32_t Read(std::uintptr_t offset) noexcept override;
    void Write(std::uintptr_t offset, std::uint32_t value) noexcept override;

private:
    std::uintptr_t base_;
};

// ---------------------------------------------------------------------------
// HseAdapter
// ---------------------------------------------------------------------------

class HseAdapter final {
public:
    /**
     * @param  mu          Register access of the messaging unit.
     * @param  shared      Memory shared with the HSE, see HseSharedMemory.
     * @param  busAddress  Address of that memory as seen by the HSE.
     * @param  ids         Identifiers from the HSE firmware package.
     */
    HseAdapter(HseMuPort&            mu,
               HseSharedMemory*      shared,
               std::uint32_t         busAddress,
               HseFirmwareIds const& ids) noexcept;
    ~HseAdapter() noexcept = default;

    HseAdapter(HseAdapter const&)            = delete;
    HseAdapter& operator=(HseAdapter const&) = delete;
    HseAdapter(HseAdapter&&)                 = delete;
    HseAdapter& operator=(HseAdapter&&)      = delete;

    /**
     * @brief  Wait until the HSE firmware reports that it is initialized.
     * @return Err(kTimeout) if it does not within kHsePollTimeoutUs. Err(kInvalidArgument)
     *         if directionVerify is the direction for generating a MAC: the HSE would then
     *         calculate a MAC and confirm success for every message.
     */
    VoidResult Init() noexcept;

    /**
     * @brief  Generate an AES-CMAC over data.
     * @param[out] mac  All zero unless the result is Ok.
     */
    VoidResult GenerateMac(std::uint8_t const* data,
                           std::uint16_t       dataLen,
                           HseKeySlot          keySlot,
                           HseMacBuffer&       mac) noexcept;

    /**
     * @brief  Verify an AES-CMAC inside the HSE.
     * @return Ok only if the HSE has confirmed the MAC. Err(kChecksumMismatch)
     *         if it is wrong, Err(kTimeout) without an answer, Err(kQueueFull)
     *         if an earlier request still occupies the channel,
     *         Err(kE2eViolation) for every other response.
     */
    VoidResult VerifyMac(std::uint8_t const* data,
                         std::uint16_t       dataLen,
                         HseKeySlot          keySlot,
                         HseMacBuffer const& mac) noexcept;

    /**
     * @brief  Fill buffer with 1 to kHseMaxRandomBytes random bytes. After an error the
     *         buffer is unchanged.
     */
    VoidResult GenerateRandom(std::uint8_t* buffer,
                               std::uint8_t  length) noexcept;

    /// True after a successful Init().
    bool IsReady() const noexcept;

private:
    VoidResult CheckInput(std::uint8_t const* data, std::uint16_t dataLen) const noexcept;
    void WriteMacDescriptor(std::uint8_t direction, std::uint16_t dataLen,
                            HseKeySlot keySlot) noexcept;
    VoidResult AcquireChannel() noexcept;
    VoidResult Execute() noexcept;

    HseMuPort&         mu_;
    HseSharedMemory*   shared_;
    std::uint32_t      busAddress_;
    HseFirmwareIds     ids_;
    std::atomic<bool>  initialised_{ false };
};

} // namespace soa
} // namespace norxs

#endif // NORXS_SOA_HSEADAPTER_HPP
