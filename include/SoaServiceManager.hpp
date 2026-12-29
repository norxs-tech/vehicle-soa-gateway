// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        SoaServiceManager.hpp
 * @brief       Service lifecycle manager for SOME/IP SD, Pub/Sub, and RPC orchestration.
 *              Maintains a static service registry and dispatches inbound/outbound events
 *              to registered handlers without dynamic allocation.
 * @project     SOA Gateway for Autonomous Safety-Supervisor
 * @standards   AUTOSAR C++14, POSIX, UN R155
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#ifndef NORXS_SOA_SOASERVICEMANAGER_HPP
#define NORXS_SOA_SOASERVICEMANAGER_HPP

#include <cstdint>
#include <array>
#include <atomic>

namespace norxs {
namespace soa {

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

static constexpr std::uint8_t  kMaxServices        = 32U;
static constexpr std::uint8_t  kMaxSubscribers      = 16U;
static constexpr std::uint8_t  kMaxPendingEvents    = 64U;
static constexpr std::uint16_t kInvalidServiceId    = 0xFFFFU;

// ---------------------------------------------------------------------------
// Error codes shared across the SOA Gateway
// ---------------------------------------------------------------------------

enum class ErrorCode : std::uint8_t {
    kOk                  = 0U,
    kNullPointer         = 1U,
    kRegistryFull        = 2U,
    kServiceNotFound     = 3U,
    kSubscriberFull      = 4U,
    kQueueFull           = 5U,
    kUnauthorized        = 6U,
    kInvalidArgument     = 7U,
    kE2eViolation        = 8U,
    kIpcBufferFull       = 9U,
    kAlreadyRegistered   = 10U,
    kNotInitialized      = 11U,
    kChecksumMismatch    = 12U,
    kSequenceError       = 13U,
    kTimeout             = 14U,
    kUnknown             = 0xFFU
};

// ---------------------------------------------------------------------------
// Result<T, E> - zero-exception error propagation (AUTOSAR AP compliant)
// ---------------------------------------------------------------------------

template <typename T>
struct Result {
    T         value{};
    ErrorCode error{ ErrorCode::kUnknown };
    bool      ok{ false };

    static Result<T> Ok(T const& v) noexcept {
        Result<T> r;
        r.value = v;
        r.error = ErrorCode::kOk;
        r.ok    = true;
        return r;
    }

    static Result<T> Err(ErrorCode e) noexcept {
        Result<T> r;
        r.error = e;
        r.ok    = false;
        return r;
    }
};

template <>
struct Result<void*> {
    ErrorCode error{ ErrorCode::kUnknown };
    bool      ok{ false };

    static Result<void*> Ok() noexcept {
        Result<void*> r;
        r.error = ErrorCode::kOk;
        r.ok    = true;
        return r;
    }
    static Result<void*> Err(ErrorCode e) noexcept {
        Result<void*> r;
        r.error = e;
        r.ok    = false;
        return r;
    }
};

using VoidResult = Result<void*>;

// ---------------------------------------------------------------------------
// Service state machine
// ---------------------------------------------------------------------------

enum class ServiceState : std::uint8_t {
    kDown        = 0U,
    kRequested   = 1U, ///< An application needs the service, there is no offer
    kAvailable   = 2U,
    kStopping    = 3U  ///< StopOffer has to be sent
};

// ---------------------------------------------------------------------------
// Service Descriptor - fully stack-allocated
// ---------------------------------------------------------------------------

struct ServiceDescriptor {
    std::uint16_t serviceId    { kInvalidServiceId };
    std::uint16_t instanceId   { 0U };
    std::uint8_t  majorVersion { 0U };
    std::uint8_t  minorVersion { 0U };
    ServiceState  state        { ServiceState::kDown };
    char          name[32]     {};
};

// ---------------------------------------------------------------------------
// Event payload - fixed-size wire frame
// ---------------------------------------------------------------------------

static constexpr std::size_t kMaxPayloadBytes = 256U;

struct SoaEvent {
    std::uint16_t serviceId  { kInvalidServiceId };
    std::uint16_t eventId    { 0U };
    std::uint32_t sessionId  { 0U };
    std::uint8_t  payloadLen { 0U };
    std::uint8_t  payload[kMaxPayloadBytes] {};
};

// ---------------------------------------------------------------------------
// Subscriber callback type (no std::function heap - use plain fn-ptr)
// ---------------------------------------------------------------------------

using EventHandler = void (*)(SoaEvent const&);

/// A place in the table belongs to one thread at a time. Subscribe() fills a free place,
/// Unsubscribe() marks it, and ProcessEvents() frees it at the start of its next call,
/// when no handler is running.
enum class SubscriberState : std::uint8_t {
    kFree    = 0U,
    kActive  = 1U,
    kRemoved = 2U
};

struct SubscriberEntry {
    std::uint16_t                serviceId { kInvalidServiceId };
    std::uint16_t                eventId   { 0U };
    EventHandler                 handler   { nullptr };
    std::atomic<SubscriberState> state     { SubscriberState::kFree };

    SubscriberEntry() noexcept = default;
    SubscriberEntry(SubscriberEntry const&)            = delete;
    SubscriberEntry& operator=(SubscriberEntry const&) = delete;
    SubscriberEntry(SubscriberEntry&&)                 = delete;
    SubscriberEntry& operator=(SubscriberEntry&&)      = delete;
};

// ---------------------------------------------------------------------------
// SoaServiceManager
// ---------------------------------------------------------------------------

class SoaServiceManager final {
public:
    SoaServiceManager() noexcept;
    ~SoaServiceManager() noexcept = default;

    SoaServiceManager(SoaServiceManager const&)            = delete;
    SoaServiceManager& operator=(SoaServiceManager const&) = delete;
    SoaServiceManager(SoaServiceManager&&)                 = delete;
    SoaServiceManager& operator=(SoaServiceManager&&)      = delete;

    /**
     * @brief  Must be called before any other method and before the threads start.
     */
    VoidResult Init() noexcept;

    // -------------------------------------------------------------------------
    // Registry of the services. One thread calls these functions.
    // -------------------------------------------------------------------------

    /**
     * @brief  Add a service. Its state is kDown.
     */
    VoidResult RegisterService(ServiceDescriptor const& desc) noexcept;

    /**
     * @brief  An application needs a service that is down: the state becomes kRequested,
     *         and the network adapter looks for the service (SOME/IP FindService).
     *         Nothing changes for a service in any other state.
     */
    VoidResult RequestService(std::uint16_t serviceId, std::uint16_t instanceId) noexcept;

    /**
     * @brief  The service is offered: from kDown or kRequested to kAvailable.
     */
    VoidResult OfferService(std::uint16_t serviceId, std::uint16_t instanceId) noexcept;

    /**
     * @brief  End an offer in two steps: kStopping until the StopOffer has been sent, and
     *         kDown with the second call. A request is withdrawn in one step.
     */
    VoidResult StopService(std::uint16_t serviceId, std::uint16_t instanceId) noexcept;

    Result<ServiceDescriptor const*> FindService(std::uint16_t serviceId,
                                                  std::uint16_t instanceId) const noexcept;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    /**
     * @brief  Call handler for every event with these identifiers. Several handlers can
     *         subscribe to the same event. One thread calls Subscribe() and Unsubscribe(),
     *         also while another one runs ProcessEvents().
     * @return Err(kSubscriberFull) if all kMaxSubscribers places are taken.
     */
    VoidResult Subscribe(std::uint16_t serviceId,
                         std::uint16_t eventId,
                         EventHandler  handler) noexcept;

    /**
     * @brief  Remove a subscription, for example from the callback of DeadSubscriberMonitor.
     *         If ProcessEvents() is running in another thread, the handler can still be
     *         called until that call has ended. The next call frees the place.
     * @return Err(kServiceNotFound) if there is no such subscription.
     */
    VoidResult Unsubscribe(std::uint16_t serviceId,
                           std::uint16_t eventId,
                           EventHandler  handler) noexcept;

    /**
     * @brief  Put an event into the queue. One thread calls this, the network receive thread.
     * @return Err(kQueueFull) if kMaxPendingEvents - 1 events are waiting.
     */
    VoidResult PublishEvent(SoaEvent const& event) noexcept;

    /**
     * @brief  Pass the waiting events to their handlers, in the order of their arrival. One
     *         thread calls this, the main safety loop. A call handles the events that are in
     *         the queue when it starts, at most kMaxPendingEvents - 1. Its duration has
     *         therefore an upper limit, whatever arrives in the meantime.
     */
    void ProcessEvents() noexcept;

private:
    bool FindServiceIndex(std::uint16_t serviceId,
                          std::uint16_t instanceId,
                          std::uint8_t& outIdx) const noexcept;
    bool IsInitialised() const noexcept;

    std::array<ServiceDescriptor, kMaxServices>   registry_{};
    std::atomic<std::uint8_t>                     registryCount_{ 0U };
    std::array<SubscriberEntry, kMaxSubscribers>  subscribers_{};
    std::array<SoaEvent, kMaxPendingEvents>       eventQueue_{};
    std::atomic<std::uint8_t>                     queueHead_{ 0U };
    std::atomic<std::uint8_t>                     queueTail_{ 0U };
    std::atomic<bool>                             initialised_{ false };
};

} // namespace soa
} // namespace norxs

#endif // NORXS_SOA_SOASERVICEMANAGER_HPP
