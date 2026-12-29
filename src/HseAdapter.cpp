// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        HseAdapter.cpp
 * @brief       HSE client: descriptor encoding, request and response over one MU
 *              channel with a bounded wait, and a closed result for every case in
 *              which the HSE has not confirmed success.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, POSIX, UN R155, ISO/SAE 21434
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#include "HseAdapter.hpp"
#include <cstring>
#include <time.h>

namespace norxs {
namespace soa {

namespace {

// Offsets inside the service descriptor (packed layout of hse_srv_desc,
// hse_mac_srv and hse_rng_srv in hse-abi.h).
constexpr std::size_t kDescServiceId     = 0U;
constexpr std::size_t kMacDirection      = 10U;  // access mode 8 and stream 9 stay 0
constexpr std::size_t kMacAlgorithm      = 12U;
constexpr std::size_t kMacCipher         = 16U;
constexpr std::size_t kMacKeyHandle      = 28U;
constexpr std::size_t kMacInputLength    = 32U;
constexpr std::size_t kMacInputAddress   = 36U;  // 64 bit
constexpr std::size_t kMacTagLenAddress  = 44U;  // 64 bit
constexpr std::size_t kMacTagAddress     = 52U;  // 64 bit
constexpr std::size_t kRngClass          = 8U;
constexpr std::size_t kRngLength         = 12U;
constexpr std::size_t kRngAddress        = 16U;  // 64 bit

constexpr std::uint32_t kChannelBit = 1UL << kHseServiceChannel;
constexpr std::uintptr_t kTr = kMuTr0 + (static_cast<std::uintptr_t>(4U) * kHseServiceChannel);
constexpr std::uintptr_t kRr = kMuRr0 + (static_cast<std::uintptr_t>(4U) * kHseServiceChannel);

// Bound for the case that the clock does not advance.
constexpr std::uint32_t kMaxPolls = 1000000U;

std::uint64_t MonotonicUs() noexcept {
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return (static_cast<std::uint64_t>(ts.tv_sec) * 1000000ULL) +
            (static_cast<std::uint64_t>(ts.tv_nsec) / 1000ULL);
}

// The HSE and the Cortex-A53 are both little endian.
void Put32(HseSharedMemory& mem, std::size_t offset, std::uint32_t value) noexcept {
    std::memcpy(&mem.descriptor[offset], &value, sizeof(value));
}

void PutAddress(HseSharedMemory& mem, std::size_t offset, std::uint64_t value) noexcept {
    std::memcpy(&mem.descriptor[offset], &value, sizeof(value));
}

// Wait until (register & mask) is not 0, at most kHsePollTimeoutUs.
bool WaitForBits(HseMuPort& mu, std::uintptr_t offset, std::uint32_t mask) noexcept {
    std::uint64_t const start = MonotonicUs();
    for (std::uint32_t i = 0U; i < kMaxPolls; ++i) {
        if ((mu.Read(offset) & mask) != 0U) {
            return true;
        }
        if ((MonotonicUs() - start) > kHsePollTimeoutUs) {
            break;
        }
    }
    return false;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// HseMuMmio
// ---------------------------------------------------------------------------

std::uint32_t HseMuMmio::Read(std::uintptr_t offset) noexcept {
    return *reinterpret_cast<volatile std::uint32_t const*>(base_ + offset);
}

void HseMuMmio::Write(std::uintptr_t offset, std::uint32_t value) noexcept {
    *reinterpret_cast<volatile std::uint32_t*>(base_ + offset) = value;
}

// ---------------------------------------------------------------------------
// Construction and Init
// ---------------------------------------------------------------------------

HseAdapter::HseAdapter(HseMuPort&            mu,
                       HseSharedMemory*      shared,
                       std::uint32_t         busAddress,
                       HseFirmwareIds const& ids) noexcept
    : mu_(mu), shared_(shared), busAddress_(busAddress), ids_(ids) {}

VoidResult HseAdapter::Init() noexcept {
    if (shared_ == nullptr) {
        return VoidResult::Err(ErrorCode::kNullPointer);
    }
    if (ids_.directionVerify == kHseDirectionGenerate) {
        return VoidResult::Err(ErrorCode::kInvalidArgument);
    }
    if (initialised_.load(std::memory_order_acquire)) {
        return VoidResult::Err(ErrorCode::kAlreadyRegistered);
    }
    if (!WaitForBits(mu_, kMuFsr, kHseStatusInitOk)) {
        return VoidResult::Err(ErrorCode::kTimeout);
    }
    initialised_.store(true, std::memory_order_release);
    return VoidResult::Ok();
}

bool HseAdapter::IsReady() const noexcept {
    return initialised_.load(std::memory_order_acquire);
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

VoidResult HseAdapter::AcquireChannel() noexcept {
    // The answer to a request that had timed out earlier is discarded here. It
    // must not be taken for the answer to the next request.
    if ((mu_.Read(kMuRsr) & kChannelBit) != 0U) {
        (void)mu_.Read(kRr);
    }

    bool const busy    = (mu_.Read(kMuFsr) & kChannelBit) != 0U;
    bool const empty   = (mu_.Read(kMuTsr) & kChannelBit) != 0U;
    bool const pending = (mu_.Read(kMuRsr) & kChannelBit) != 0U;
    if (busy || !empty || pending) {
        // The HSE may still use the shared memory, it must not be changed.
        return VoidResult::Err(ErrorCode::kQueueFull);
    }

    shared_->descriptor.fill(0U);
    shared_->output.fill(0U);
    return VoidResult::Ok();
}

VoidResult HseAdapter::Execute() noexcept {
    // Descriptor and input must be in memory before the HSE is notified.
    std::atomic_thread_fence(std::memory_order_seq_cst);
    mu_.Write(kTr, busAddress_ + static_cast<std::uint32_t>(
                                     offsetof(HseSharedMemory, descriptor)));

    if (!WaitForBits(mu_, kMuRsr, kChannelBit)) {
        return VoidResult::Err(ErrorCode::kTimeout);
    }

    std::uint32_t const response = mu_.Read(kRr);
    std::atomic_thread_fence(std::memory_order_seq_cst);

    if (response == static_cast<std::uint32_t>(HseResponse::kOk)) {
        return VoidResult::Ok();
    }
    if (response == static_cast<std::uint32_t>(HseResponse::kVerifyFailed)) {
        return VoidResult::Err(ErrorCode::kChecksumMismatch);
    }
    return VoidResult::Err(ErrorCode::kE2eViolation);
}

// ---------------------------------------------------------------------------
// MAC
// ---------------------------------------------------------------------------

VoidResult HseAdapter::CheckInput(std::uint8_t const* data,
                                   std::uint16_t       dataLen) const noexcept {
    if (!IsReady()) {
        return VoidResult::Err(ErrorCode::kNotInitialized);
    }
    if (data == nullptr) {
        return VoidResult::Err(ErrorCode::kNullPointer);
    }
    if ((dataLen == 0U) || (dataLen > kHseMaxInputBytes)) {
        return VoidResult::Err(ErrorCode::kInvalidArgument);
    }
    return VoidResult::Ok();
}

void HseAdapter::WriteMacDescriptor(std::uint8_t direction, std::uint16_t dataLen,
                                     HseKeySlot keySlot) noexcept {
    HseSharedMemory& mem = *shared_;
    std::uint64_t const base = busAddress_;

    Put32(mem, kDescServiceId, static_cast<std::uint32_t>(HseServiceId::kMac));
    mem.descriptor[kMacDirection] = direction;
    mem.descriptor[kMacAlgorithm] = ids_.macAlgorithmCmac;
    mem.descriptor[kMacCipher]    = kHseCipherAes;
    Put32(mem, kMacKeyHandle, static_cast<std::uint32_t>(keySlot));
    Put32(mem, kMacInputLength, dataLen);
    PutAddress(mem, kMacInputAddress,  base + offsetof(HseSharedMemory, input));
    PutAddress(mem, kMacTagLenAddress, base + offsetof(HseSharedMemory, tagLength));
    PutAddress(mem, kMacTagAddress,    base + offsetof(HseSharedMemory, output));
    mem.tagLength = kHseMacLengthBytes;
}

VoidResult HseAdapter::GenerateMac(std::uint8_t const* data,
                                    std::uint16_t       dataLen,
                                    HseKeySlot          keySlot,
                                    HseMacBuffer&       mac) noexcept {
    mac.bytes.fill(0U);

    VoidResult result = CheckInput(data, dataLen);
    if (!result.ok) {
        return result;
    }
    result = AcquireChannel();
    if (!result.ok) {
        return result;
    }

    std::memcpy(shared_->input.data(), data, dataLen);
    WriteMacDescriptor(kHseDirectionGenerate, dataLen, keySlot);

    result = Execute();
    if (!result.ok) {
        return result;
    }
    if (shared_->tagLength != kHseMacLengthBytes) {
        return VoidResult::Err(ErrorCode::kE2eViolation);
    }

    std::memcpy(mac.bytes.data(), shared_->output.data(), mac.bytes.size());
    return VoidResult::Ok();
}

VoidResult HseAdapter::VerifyMac(std::uint8_t const* data,
                                  std::uint16_t       dataLen,
                                  HseKeySlot          keySlot,
                                  HseMacBuffer const& mac) noexcept {
    VoidResult result = CheckInput(data, dataLen);
    if (!result.ok) {
        return result;
    }
    result = AcquireChannel();
    if (!result.ok) {
        return result;
    }

    std::memcpy(shared_->input.data(), data, dataLen);
    std::memcpy(shared_->output.data(), mac.bytes.data(), mac.bytes.size());
    WriteMacDescriptor(ids_.directionVerify, dataLen, keySlot);

    return Execute();
}

// ---------------------------------------------------------------------------
// Random numbers
// ---------------------------------------------------------------------------

VoidResult HseAdapter::GenerateRandom(std::uint8_t* buffer,
                                        std::uint8_t  length) noexcept {
    if (!IsReady()) {
        return VoidResult::Err(ErrorCode::kNotInitialized);
    }
    if (buffer == nullptr) {
        return VoidResult::Err(ErrorCode::kNullPointer);
    }
    if ((length == 0U) || (length > kHseMaxRandomBytes)) {
        return VoidResult::Err(ErrorCode::kInvalidArgument);
    }
    if ((mu_.Read(kMuFsr) & kHseStatusRngInitOk) == 0U) {
        return VoidResult::Err(ErrorCode::kNotInitialized);
    }

    VoidResult result = AcquireChannel();
    if (!result.ok) {
        return result;
    }

    HseSharedMemory& mem = *shared_;
    std::uint32_t const requested = (length < kHseMinRandomBytes) ? kHseMinRandomBytes
                                                                  : length;
    Put32(mem, kDescServiceId, static_cast<std::uint32_t>(HseServiceId::kRandomNumber));
    mem.descriptor[kRngClass] = kHseRandomClassPtg3;
    Put32(mem, kRngLength, requested);
    PutAddress(mem, kRngAddress, static_cast<std::uint64_t>(busAddress_) +
                                 offsetof(HseSharedMemory, output));

    result = Execute();
    if (result.ok) {
        std::memcpy(buffer, mem.output.data(), length);
    }
    mem.output.fill(0U);
    return result;
}

} // namespace soa
} // namespace norxs
