// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        IpcBridge.cpp
 * @brief       IPC Bridge implementation: SoaEvent -> IpcSlot translation,
 *              AUTOSAR E2E Profile 5 CRC injection, and lock-free SPSC ring-buffer
 *              write into cross-core shared SRAM with explicit ARM memory barriers.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, POSIX, UN R155, AUTOSAR E2E Profile 5
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        This is a reference implementation showcasing norxs's SOA architecture.
 * =====================================================================================
 */

#include "IpcBridge.hpp"
#include <cstddef>
#include <cstring>
#include <utility>

namespace norxs {
namespace soa {

// ---------------------------------------------------------------------------
// CRC-16 lookup table (polynomial 0x1021, not reflected)
// Generated at compile time via constexpr, resides in .rodata
// ---------------------------------------------------------------------------

namespace {

constexpr std::uint16_t GenerateCrcEntry(std::uint8_t idx) noexcept {
    std::uint16_t crc = static_cast<std::uint16_t>(static_cast<std::uint32_t>(idx) << 8U);
    for (std::uint8_t bit = 0U; bit < 8U; ++bit) {
        if ((crc & 0x8000U) != 0U) {
            crc = static_cast<std::uint16_t>((static_cast<std::uint32_t>(crc) << 1U) ^ 0x1021U);
        } else {
            crc = static_cast<std::uint16_t>(static_cast<std::uint32_t>(crc) << 1U);
        }
    }
    return crc;
}

template <std::size_t... I>
constexpr std::array<std::uint16_t, 256U>
MakeCrcTable(std::index_sequence<I...>) noexcept {
    return {{ GenerateCrcEntry(static_cast<std::uint8_t>(I))... }};
}

} // anonymous namespace

// Static member definition
std::array<std::uint16_t, 256U> const IpcBridge::kCrcTable_ =
    MakeCrcTable(std::make_index_sequence<256U>{});

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

IpcBridge::IpcBridge(IpcRingBuffer* sramBase) noexcept
    : ring_(sramBase) {}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------

VoidResult IpcBridge::Init() noexcept {
    if (ring_ == nullptr) {
        return VoidResult::Err(ErrorCode::kNullPointer);
    }
    if (initialised_) {
        return VoidResult::Err(ErrorCode::kAlreadyRegistered);
    }

    // Zero the entire ring buffer in shared SRAM before advertising it.
    static_assert(sizeof(IpcRingBuffer) <= 8192U,
                  "IpcRingBuffer exceeds expected SRAM budget");

    std::memset(ring_, 0, sizeof(IpcRingBuffer));

    ring_->head = 0U;
    ring_->tail = 0U;
    ring_->pad  = 0U;

    // Full seq_cst fence: all prior writes must be visible to M7 before magic.
    std::atomic_thread_fence(std::memory_order_seq_cst);

    ring_->magic = kIpcMagic;

    // Second barrier: M7 cannot observe slots before seeing the magic marker.
    std::atomic_thread_fence(std::memory_order_seq_cst);

    head_        = 0U;
    seqCounter_  = 0U;
    initialised_ = true;
    return VoidResult::Ok();
}

// ---------------------------------------------------------------------------
// CRC
// ---------------------------------------------------------------------------

constexpr std::uint16_t IpcBridge::kCrcStart;

std::uint16_t IpcBridge::ComputeCrc16(std::uint8_t const* data,
                                        std::size_t         length,
                                        std::uint16_t       start) noexcept {
    std::uint16_t crc = start;
    if (data == nullptr) {
        return crc;
    }

    for (std::size_t i = 0U; i < length; ++i) {
        std::uint8_t const tableIdx =
            static_cast<std::uint8_t>((static_cast<std::uint32_t>(crc) >> 8U) ^ data[i]);
        crc = static_cast<std::uint16_t>((static_cast<std::uint32_t>(crc) << 8U) ^
                                         kCrcTable_[tableIdx]);
    }

    return crc;
}

std::uint16_t IpcBridge::ComputeProfile5Crc(std::uint8_t const* data,
                                              std::size_t         length,
                                              std::uint16_t       dataId) noexcept {
    static constexpr std::size_t kCrcFieldBytes = 2U;

    std::uint16_t crc = kCrcStart;
    if ((data != nullptr) && (length > kCrcFieldBytes)) {
        crc = ComputeCrc16(&data[kCrcFieldBytes], length - kCrcFieldBytes, crc);
    }

    std::array<std::uint8_t, 2U> const id{{
        static_cast<std::uint8_t>(dataId & 0x00FFU),
        static_cast<std::uint8_t>(static_cast<std::uint32_t>(dataId) >> 8U)
    }};
    return ComputeCrc16(id.data(), id.size(), crc);
}

// ---------------------------------------------------------------------------
// VerifyE2e  (used by the M7 consumer or unit tests)
// ---------------------------------------------------------------------------

VoidResult IpcBridge::VerifyE2e(IpcSlot const& slot,
                                  std::uint8_t   expectedCounter) noexcept {
    std::uint16_t const computed = ComputeProfile5Crc(
        reinterpret_cast<std::uint8_t const*>(&slot), sizeof(IpcSlot), kIpcDataId);

    if (computed != slot.e2eHeader.crc) {
        return VoidResult::Err(ErrorCode::kChecksumMismatch);
    }

    if (slot.e2eHeader.counter != expectedCounter) {
        return VoidResult::Err(ErrorCode::kSequenceError);
    }

    return VoidResult::Ok();
}

// ---------------------------------------------------------------------------
// ApplyE2eHeader  (private: stamps header fields and CRC into the slot)
// ---------------------------------------------------------------------------

void IpcBridge::ApplyE2eHeader(IpcSlot& slot) noexcept {
    slot.e2eHeader.counter  = seqCounter_;
    slot.e2eHeader.layoutId = kIpcLayoutId;
    slot.e2eHeader.length   = static_cast<std::uint16_t>(sizeof(IpcSlot));
    slot.e2eHeader.reserved = 0x0000U;
    slot.e2eHeader.crc      = ComputeProfile5Crc(
        reinterpret_cast<std::uint8_t const*>(&slot), sizeof(IpcSlot), kIpcDataId);

    // The counter of Profile 5 starts at 0 and wraps from 255 to 0.
    seqCounter_ = static_cast<std::uint8_t>(seqCounter_ + 1U);
}

// ---------------------------------------------------------------------------
// Send  (lock-free SPSC enqueue with E2E injection)
// ---------------------------------------------------------------------------

VoidResult IpcBridge::Send(SoaEvent const& event) noexcept {
    if (!initialised_) {
        return VoidResult::Err(ErrorCode::kNotInitialized);
    }
    if (ring_ == nullptr) {
        return VoidResult::Err(ErrorCode::kNullPointer);
    }
    if (event.payloadLen > static_cast<std::uint8_t>(kIpcPayloadBytes)) {
        return VoidResult::Err(ErrorCode::kInvalidArgument);
    }

    // ring_->head and ring_->tail are volatile uint32_t in shared SRAM (mapped
    // non-cacheable by the linker script). std::atomic<> is not used because the
    // layout must stay compatible with the C consumer on the M7. The volatile
    // access and the fences give the required ordering on the Cortex-A53.
    std::uint32_t const tail = ring_->tail;

    // Acquire fence: slot memory released by the M7 must be visible before reuse.
    std::atomic_thread_fence(std::memory_order_acquire);

    // Shared memory is not trusted as an index. The producer index is kept in
    // private memory; a changed copy or an index out of range means that another
    // bus master has written to the control block.
    if ((ring_->magic != kIpcMagic) || (ring_->head != head_) || (tail >= kIpcRingSlots)) {
        return VoidResult::Err(ErrorCode::kE2eViolation);
    }

    std::uint32_t const nextHead = (head_ + 1U) & kIpcRingSlotMask;

    if (nextHead == tail) {
        return VoidResult::Err(ErrorCode::kIpcBufferFull);
    }

    // Populate the IPC slot from the SoaEvent
    IpcSlot& slot     = ring_->slots[head_];
    slot.serviceId    = event.serviceId;
    slot.eventId      = event.eventId;
    slot.sessionId    = event.sessionId;
    slot.payloadLen   = event.payloadLen;
    slot.reserved[0]  = 0U;
    slot.reserved[1]  = 0U;
    slot.reserved[2]  = 0U;

    std::memset(slot.payload, 0, kIpcPayloadBytes);
    if (event.payloadLen > 0U) {
        std::memcpy(slot.payload, event.payload, event.payloadLen);
    }

    // Stamp E2E header (includes CRC computation over the completed slot)
    ApplyE2eHeader(slot);

    // seq_cst fence: all slot writes must complete and be visible to M7
    // before the head pointer advances. Equivalent to DMB SY on Cortex-A53.
    std::atomic_thread_fence(std::memory_order_seq_cst);

    // Advance producer head - M7 consumer will observe the new slot.
    ring_->head = nextHead;
    head_       = nextHead;

    // Final release fence so the head store is not reordered past future writes.
    std::atomic_thread_fence(std::memory_order_release);

    return VoidResult::Ok();
}

} // namespace soa
} // namespace norxs
